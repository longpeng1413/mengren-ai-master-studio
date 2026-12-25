import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import {
  appendFileSync,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmdirSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, extname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { inflateSync } from 'node:zlib';

const SECRET_RE = /([?&]?(?:api[_-]?key|secret|passphrase|token|leaseToken|password|signature|private[_-]?key)["']?\s*[=:]\s*["']?)[^\s&,'")\}]+/gi;
const IGNORED_DIRS = new Set([
  '.audit', '.git', 'node_modules', 'target', 'dist', 'build', '__pycache__', '.venv', 'venv', '.cache', '.dart_tool', '.tools',
  '.gradle', '.kotlin', '.cxx', '.idea', '.next', '.nuxt', '.turbo', '.parcel-cache', '.pytest_cache', '.mypy_cache', '.ruff_cache',
]);
const BUILT_IN_PRIVATE_DIR_NAMES = new Set(['private-signing', '.ssh', '.gnupg', 'secrets']);
const BUILT_IN_PRIVATE_PATH_RES = [
  /(?:^|\/)mengren\/private(?:\/|$)/i,
  /(?:^|\/)private-signing(?:\/|$)/i,
  /(?:^|\/)(?:\.ssh|\.gnupg)(?:\/|$)/i,
];
const PROTECTED_BUSINESS_ROOTS = new Set([
  'src', 'app', 'lib', 'bin', 'scripts', 'tests', 'test', 'crates', 'packages',
  'server', 'client', 'web', 'android', 'ios', 'windows', 'xiyue', 'source',
  'public', 'assets', 'docs', 'config', 'core', 'modules',
]);
const SENSITIVE_EXCLUSION_SEGMENT_RE = /(?:private|secret|signing|keystore|credential|cert|vault|token)/i;
const DISALLOWED_EXCLUSION_EXT_RE = /\.(?:mjs|cjs|js|jsx|ts|tsx|rs|py|dart|go|java|kt|c|cc|cpp|h|hpp|cs|ps1|sh|bat|cmd|json|yaml|yml|toml|md|txt|html|css|vue|svelte)$/i;
const TIDY_TEMP_FILE_RE = /\.(?:bak|orig|tmp|swp|swo)$/i;
const TEST_FILE_RE = /(?:^|\/)(?:test[s]?\/.*(?:\.test|\.spec|_test)?\.[a-z0-9]+|.*(?:\.test|\.spec|_test)\.[a-z0-9]+|test_[^/]+\.py)$/i;
const STRICT_TEST_ENTRY_RE = /(?:^|\/)(?:.*(?:\.test|\.spec|_test)\.(?:mjs|cjs|js|ts|jsx|tsx))$/i;
const SOURCE_CODE_EXT_RE = /\.(?:mjs|cjs|js|jsx|ts|tsx|rs|py|dart|go|java|kt|c|cc|cpp|h|hpp|cs)$/i;
const SYNTAX_ONLY_FLAG_RE = /^(?:--check|--syntax-only|--dry-run|--list|--parse-only)$/i;

export function scrubText(s) {
  return String(s ?? '')
    .replace(SECRET_RE, '$1***')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer ***');
}

export function sha256File(p) {
  if (!p || !existsSync(p)) return null;
  return createHash('sha256').update(readFileSync(p)).digest('hex');
}

function sha256Text(s) {
  return createHash('sha256').update(String(s ?? ''), 'utf8').digest('hex');
}

const WIN_CMD_SHIM_BASE_RE = /^(?:npm|npx|pnpm|pnpx|yarn|yarnpkg|corepack|gradlew|gradle)$/i;
const WIN_CMD_EXT_RE = /\.(?:cmd|bat)$/i;
const WIN_CMD_META_RE = /([()%!^"<>&|;, ])/g;

function needsWindowsCmdWrapper(cmd, opts = {}) {
  if (process.platform !== 'win32') return false;
  if (opts && opts.shell) return false;
  const raw = String(cmd || '').trim();
  if (!raw) return false;
  if (WIN_CMD_EXT_RE.test(raw)) return true;
  return WIN_CMD_SHIM_BASE_RE.test(basename(raw));
}

function escapeWinCmdExecutable(cmd) {
  return String(cmd ?? '').replace(WIN_CMD_META_RE, '^$1');
}

function escapeWinCmdArgument(arg) {
  let s = String(arg ?? '');
  s = s.replace(/(\\*)"/g, '$1$1\\"');
  s = s.replace(/(\\*)$/, '$1$1');
  s = `"${s}"`;
  s = s.replace(WIN_CMD_META_RE, '^$1');
  s = s.replace(WIN_CMD_META_RE, '^$1');
  return s;
}

function buildWinCmdLine(cmd, args = []) {
  return [escapeWinCmdExecutable(cmd), ...args.map(escapeWinCmdArgument)].join(' ');
}

export function spawnCommandCrossPlatform(cmd, args = [], opts = {}) {
  const safeArgs = Array.isArray(args) ? args.map((a) => String(a ?? '')) : [];
  const mergedOpts = { encoding: 'utf8', windowsHide: true, ...opts };
  let res;
  if (needsWindowsCmdWrapper(cmd, mergedOpts)) {
    const cmdStr = String(cmd ?? '');
    if (/[\r\n\0]/.test(cmdStr) || safeArgs.some((a) => /[\r\n\0]/.test(a))) {
      const err = Object.assign(new Error('Command or arguments contain illegal control characters'), { code: 'EINVAL' });
      res = { pid: 0, output: [null, '', ''], stdout: '', stderr: '', status: 1, signal: null, error: err };
    } else {
      const comspec = process.env.ComSpec || process.env.COMSPEC || 'cmd.exe';
      const cmdLine = buildWinCmdLine(cmdStr, safeArgs);
      res = spawnSync(comspec, ['/d', '/s', '/c', `"${cmdLine}"`], {
        ...mergedOpts,
        shell: false,
        windowsVerbatimArguments: true,
      });
    }
  } else {
    res = spawnSync(cmd, safeArgs, mergedOpts);
  }
  if (res && res.error && res.error.code !== 'ETIMEDOUT') {
    const errCode = res.error.code || 'UNKNOWN';
    const errMsg = res.error.message || String(res.error);
    const tag = `[SPAWN_ERROR:${errCode}] ${errMsg}`;
    const prevStderr = typeof res.stderr === 'string' ? res.stderr : '';
    res.stderr = prevStderr ? `${prevStderr}\n${tag}` : tag;
    if (res.status === null || res.status === undefined || res.status === 0) {
      res.status = 1;
    }
  }
  return res;
}

function atomicWriteJson(filePath, data) {
  mkdirSync(dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${process.pid}.${randomUUID()}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, 'utf8');
  renameSync(tmp, filePath);
}

function escapeRegExp(s) {
  return String(s ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function safeIsFile(absPath) {
  if (!absPath) return false;
  try {
    return existsSync(absPath) && statSync(absPath).isFile();
  } catch {
    return false;
  }
}

function resolveInside(rootDir, relPath) {
  if (!relPath || typeof relPath !== 'string' || !relPath.trim()) return null;
  if (isAbsolute(relPath)) return null;
  const root = resolve(rootDir);
  const abs = resolve(root, relPath);
  const rel = relative(root, abs);
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) return null;
  return { abs, rel: rel.replace(/\\/g, '/') };
}

export function sanitizeForExternalReport(value) {
  if (typeof value === 'string') return scrubText(value);
  if (Array.isArray(value)) return value.map((v) => sanitizeForExternalReport(v));
  if (!value || typeof value !== 'object') return value;
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (/^(?:token|leaseToken|secret|apiKey|passphrase|password|privateKey)$/i.test(k)) {
      out[k] = v ? '***REDACTED***' : v;
    } else {
      out[k] = sanitizeForExternalReport(v);
    }
  }
  return out;
}

export function detectReadOnlyConstraint(plainRequest) {
  const text = String(plainRequest || '').trim();
  if (!text) return false;
  const strongReadOnlyRe =
    /(?:只审核|只审查|仅审核|仅审查|只审|只查|只排查|仅排查|只定位|仅定位|只看|只找原因|只分析|只诊断|只评估|只读|先别动手|先不要动手|先别改|暂不修改|暂时不改|暂时不要写|先不写代码|不写代码|不要写代码|别写代码|不碰代码|不动代码|禁止修改代码|不得修改代码|不要改代码|别改代码|任何文件都不要动|不要动任何文件|别动任何文件|禁止改文件|read-?only|audit\s+only|investigate\s+only|do\s+not\s+(?:edit|modify|change|touch|write)\s+(?:any\s+)?(?:code|files?|source))/i;
  if (strongReadOnlyRe.test(text)) return true;

  const strippedDataProtect = text.replace(
    /(?:别动|不要动|不得改动|不要改动|不改动|禁止修改|不得修改|不要改|别改)\s*(?:原笔记|原件|原文件|原数据|原来的数据|原有数据|用户数据|原文档|源文件)/gi,
    '',
  );
  return /(?:别改|不要改|别动|不要动|勿改|勿动|不修改|不要修改|禁止修改|不得修改|不改动|不要改动|do\s+not\s+(?:edit|modify|change|touch))/i.test(
    strippedDataProtect,
  );
}

export function selectPlaybookRoute(plainRequest) {
  const text = String(plainRequest || '').trim();
  if (detectReadOnlyConstraint(text)) {
    return 'read-only-investigation';
  }
  if (/回滚|撤回版本|暂停运行|紧急停止|rollback/i.test(text)) return 'safe-pause-or-rollback';
  if (/卡顿|慢|提速|延迟|内存|性能|benchmark|perf/i.test(text)) return 'perf-hillclimb';
  if (/报错|出错|修复|修一下|故障|不对|异常|失败|崩溃|出来了两份|重复导出|又出来了|复发|bug|error|fail/i.test(text)) {
    return 'scientific-bugfix';
  }
  if (/重构|拆分|清理架构|refactor/i.test(text)) return 'behavior-preserving-refactor';
  if (/界面|排版|样式|对齐|按钮遮挡|布局|ui|css/i.test(text)) return 'visual-parity';
  return 'feature-delivery';
}

function probePlatformsFromRepo(projectDir) {
  if (!projectDir || !existsSync(projectDir)) return [];
  const root = resolve(projectDir);
  const found = [];
  if (existsSync(join(root, 'android')) || existsSync(join(root, 'app', 'src-tauri', 'tauri.android.conf.json'))) {
    found.push('android');
  }
  if (
    existsSync(join(root, 'src-tauri')) ||
    existsSync(join(root, 'app', 'src-tauri')) ||
    existsSync(join(root, 'electron'))
  ) {
    found.push('windows-desktop');
  }
  if (
    existsSync(join(root, 'index.html')) ||
    existsSync(join(root, 'app', 'index.html')) ||
    existsSync(join(root, 'vite.config.ts')) ||
    existsSync(join(root, 'vite.config.js')) ||
    existsSync(join(root, 'public'))
  ) {
    found.push('web');
  }
  if (existsSync(join(root, 'server'))) found.push('server');
  if (existsSync(join(root, 'bin'))) {
    found.push('cli');
  } else if (existsSync(join(root, 'package.json'))) {
    try {
      const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
      if (pkg && pkg.bin) found.push('cli');
    } catch {}
  }
  return [...new Set(found)];
}

export function detectImpactedPlatforms(plainRequest, projectDir = '') {
  const text = String(plainRequest || '');
  const detected = [];
  const rules = [
    ['android', /安卓|android|\bapk\b/i],
    ['web', /网页版|网页端|网页|\bweb\b|\bh5\b|浏览器/i],
    ['ios', /\bios\b|iphone|ipad/i],
    ['windows-desktop', /windows|桌面版|电脑端|桌面端|desktop/i],
    ['macos', /macos|\bmac\b/i],
    ['linux', /\blinux\b/i],
    ['server', /服务端|后端|服务器|\bserver\b/i],
    ['cli', /命令行|\bcli\b/i],
  ];
  for (const [name, re] of rules) {
    if (re.test(text)) detected.push(name);
  }
  if (/(?:三端|全端|所有端|各端|多端|跨端)/i.test(text)) {
    const repoEnds = probePlatformsFromRepo(projectDir);
    for (const p of ['windows-desktop', 'android', 'web', ...repoEnds]) {
      if (!detected.includes(p)) detected.push(p);
    }
  }
  if (detected.length === 0 && projectDir) {
    for (const p of probePlatformsFromRepo(projectDir)) {
      if (!detected.includes(p)) detected.push(p);
    }
  }
  return detected.length ? detected : ['desktop-or-cli'];
}

const ENTRYPOINT_STOPWORDS = new Set([
  'and', 'or', 'to', 'from', 'in', 'of', 'the', 'a', 'an', 'with', 'for', 'on', 'by', 'at', 'as', 'into', 'via',
  'is', 'are', 'was', 'were', 'be', 'not', 'no', 'if', 'then', 'else', 'but', 'so', 'that', 'which', 'where',
  'when', 'while', 'without', 'must', 'should', 'can', 'will', 'does', 'do', 'did', 'has', 'have', 'had',
]);

const ENGLISH_PROSE_VERBS = new Set([
  'removes', 'remove', 'filters', 'filter', 'exports', 'cleans', 'deduplicates', 'deduplicate', 'fixes', 'writes',
  'outputs', 'returns', 'handles', 'preserves', 'preserve', 'keeps', 'keep', 'properly', 'correctly', 'safely',
  'converts', 'transforms', 'sorts', 'formats', 'ignores', 'skips', 'drops', 'strips', 'trims', 'validates',
]);

const BLANK_CLAUSE_RE = /(?:空白|空标题|空标签|空项|空行|空串|空名称|空姓名|空记录|空值|过滤空)/;
const OBJ_TEXT_FIELDS = ['title', 'name', 'tag', 'label', 'text', 'value', 'subject', 'email', 'url'];

const VALUE_TAKING_OPTION_RE =
  /^--(?:mode|format|type|env|locale|lang|sep|delimiter|encoding|profile|target|channel|scope|level|filter|sort|order|field|key|column|limit|max|min|prefix|suffix|tag|preset|style|stage|schema|version|config)$/i;
const IO_INPUT_FLAG_RE = /^(?:--input|--in|-i|--file|--src|--from)$/i;
const IO_OUTPUT_FLAG_RE = /^(?:--output|--out|-o|--dest|--to)$/i;
const SAFE_NODE_RUNTIME_FLAG_RE =
  /^(?:--experimental-strip-types|--no-warnings|--enable-source-maps|--disable-proto=[a-z]+|--max-old-space-size=\d+)$/i;
const RUNNER_WORD_RE = /^(?:node(?:\.exe)?|tsx|python3?|py|npm|pnpm|yarn)$/i;
const SCRIPT_EXT_RE = /\.(?:mjs|cjs|js|ts|py)$/i;
const DATA_FILE_EXT_RE = /\.(?:json|jsonl|txt|csv|tsv|md|xml|yaml|yml|html|out|log)$/i;
const HARD_STOP_CHAR_RE = /[\r\n，,。；;：:！!？?）)\]】》」]/;
const CJK_CHAR_RE = /[\u3400-\u9fff\u3000-\u303f]/;

function normalizeEntryRelPath(rawPath) {
  return String(rawPath || '')
    .trim()
    .replace(/^['"`《「]+|['"`》」]+$/g, '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '');
}

function unquoteOptionAssign(tok) {
  const m = /^(--?[A-Za-z0-9][A-Za-z0-9._-]*)=(['"])(.*)\2$/.exec(String(tok || ''));
  return m ? `${m[1]}=${m[3]}` : String(tok || '');
}

function formatEntryRawSpec(runtime, relPath, fixedArgs = [], runtimeArgs = []) {
  const safePath = /\s/.test(relPath) ? `"${relPath}"` : relPath;
  const parts = [runtime, ...runtimeArgs, safePath, ...fixedArgs].filter(Boolean);
  return parts.join(' ');
}

function isPlaceholderToken(tok) {
  const s = String(tok || '').trim();
  if (!s) return false;
  if (/^<[^<>\r\n]+>$/.test(s) || /^\[[^\[\]\r\n]+\]$/.test(s) || /^\{[^{}\r\n]+\}$/.test(s)) return true;
  if (/^\$[A-Z_][A-Z0-9_]*$/.test(s)) return true;
  return /^(?:INPUT_FILE|OUTPUT_FILE|IN_FILE|OUT_FILE|DATA_JSON|PAYLOAD)$/i.test(s);
}

function classifyPlaceholderRole(tok) {
  const s = String(tok || '').toLowerCase();
  if (/(?:out|dest|target|result|dist)/.test(s)) return 'output';
  return 'input';
}

function readNextCommandToken(text, startPos, stopQuote = '', allowScriptExtCutoff = false) {
  let i = startPos;
  while (i < text.length && (text[i] === ' ' || text[i] === '\t')) i++;
  if (i >= text.length) return null;
  const ch = text[i];
  if (stopQuote && ch === stopQuote) return { stoppedByQuote: true, end: i + 1 };
  if (HARD_STOP_CHAR_RE.test(ch)) return null;

  if (ch === '"' || ch === "'") {
    const closeIdx = text.indexOf(ch, i + 1);
    if (closeIdx < 0 || /[\r\n]/.test(text.slice(i + 1, closeIdx))) {
      return { unclosedQuote: true, value: text.slice(i), end: text.length };
    }
    return { value: text.slice(i + 1, closeIdx), quoted: true, quoteChar: ch, start: i, end: closeIdx + 1 };
  }

  if (ch === '<' || ch === '[' || ch === '{') {
    const closeCh = ch === '<' ? '>' : ch === '[' ? ']' : '}';
    const closeIdx = text.indexOf(closeCh, i + 1);
    if (closeIdx > i + 1 && !/[\r\n]/.test(text.slice(i, closeIdx))) {
      return { value: text.slice(i, closeIdx + 1), isPlaceholder: true, start: i, end: closeIdx + 1 };
    }
  }

  let end = i;
  let innerQuote = '';
  while (end < text.length) {
    const c = text[end];
    if (innerQuote) {
      if (c === innerQuote) innerQuote = '';
      end++;
      continue;
    }
    if (stopQuote && c === stopQuote) break;
    if (c === ' ' || c === '\t' || HARD_STOP_CHAR_RE.test(c) || c === '`' || c === '《' || c === '「') break;
    if (!allowScriptExtCutoff && end > i && CJK_CHAR_RE.test(c)) {
      let scan = end;
      while (scan < text.length && text[scan] !== ' ' && text[scan] !== '\t' && !HARD_STOP_CHAR_RE.test(text[scan]) && text[scan] !== '`' && text[scan] !== '"' && text[scan] !== "'" && text[scan] !== '《' && text[scan] !== '「') {
        scan++;
      }
      const seg = text.slice(i, scan);
      const dataM = /^(.*?\.(?:json|jsonl|txt|csv|tsv|md|xml|yaml|yml|html|out|log))(?=$|[\s，,。；;：:）)\]】`"']|[\u3400-\u9fff])/i.exec(seg);
      if (dataM) {
        end = i + dataM[1].length;
        break;
      }
      break;
    }
    if ((c === '"' || c === "'") && end > i && text[end - 1] === '=') {
      innerQuote = c;
      end++;
      continue;
    }
    if (c === '"' || c === "'") break;
    end++;
  }
  if (end === i) return null;
  let raw = text.slice(i, end);
  if (allowScriptExtCutoff) {
    const extM = /^(.*?\.(?:mjs|cjs|js|ts|py|sh|ps1|bat|cmd))(?=[\u3400-\u9fff\u3000-\u303f]|$)/i.exec(raw);
    if (extM) {
      raw = extM[1];
      end = i + raw.length;
    }
  }
  return { value: raw, quoted: false, isPlaceholder: isPlaceholderToken(raw), start: i, end };
}

function parseTrailingEntryArgs(text, startPos, stopQuote = '') {
  const fixedArgs = [];
  const argTemplate = [];
  const ioFlagSpec = {};
  const inlineOutputTargets = [];
  let pos = startPos;
  let positionalSubCount = 0;

  while (pos < text.length) {
    const tok = readNextCommandToken(text, pos, stopQuote, false);
    if (!tok || tok.stoppedByQuote || tok.unclosedQuote) break;
    const rawVal = tok.value;
    const val = tok.quoted ? rawVal : unquoteOptionAssign(rawVal);
    if (!tok.quoted && CJK_CHAR_RE.test(val) && !DATA_FILE_EXT_RE.test(val)) break;

    if (!tok.quoted && val === '--') {
      pos = tok.end;
      continue;
    }

    if (tok.isPlaceholder || isPlaceholderToken(val)) {
      argTemplate.push({ kind: 'placeholder', role: classifyPlaceholderRole(val), raw: val });
      pos = tok.end;
      continue;
    }

    const eqIoIn = /^(--(?:input|in|file|src|from)|-i)=(.+)$/i.exec(val);
    if (eqIoIn) {
      const flagName = eqIoIn[1];
      const rhs = eqIoIn[2].replace(/^['"]|['"]$/g, '');
      ioFlagSpec.inputFlag = flagName;
      if (!isPlaceholderToken(rhs)) ioFlagSpec.declaredInputFile = normalizeEntryRelPath(rhs);
      argTemplate.push({ kind: 'io_input_flag', flag: flagName, inlineEquals: true });
      pos = tok.end;
      continue;
    }

    const eqIoOut = /^(--(?:output|out|dest|to)|-o)=(.+)$/i.exec(val);
    if (eqIoOut) {
      const flagName = eqIoOut[1];
      const rhs = eqIoOut[2].replace(/^['"]|['"]$/g, '');
      ioFlagSpec.outputFlag = flagName;
      if (!isPlaceholderToken(rhs)) {
        const relOut = normalizeEntryRelPath(rhs);
        ioFlagSpec.declaredOutputFile = relOut;
        if (relOut && !relOut.startsWith('..') && !isAbsolute(relOut) && DATA_FILE_EXT_RE.test(relOut)) {
          inlineOutputTargets.push(relOut);
        }
      }
      argTemplate.push({ kind: 'io_output_flag', flag: flagName, inlineEquals: true });
      pos = tok.end;
      continue;
    }

    if (IO_INPUT_FLAG_RE.test(val) || val === '-f') {
      const next = readNextCommandToken(text, tok.end, stopQuote, false);
      const nextLooksLikeIoTarget =
        next &&
        !next.stoppedByQuote &&
        !next.unclosedQuote &&
        (next.isPlaceholder ||
          isPlaceholderToken(next.value) ||
          (next.quoted && (DATA_FILE_EXT_RE.test(next.value) || /[\\/]/.test(next.value))) ||
          DATA_FILE_EXT_RE.test(next.value) ||
          /[\\/]/.test(next.value));
      if (nextLooksLikeIoTarget) {
        ioFlagSpec.inputFlag = val;
        if (!next.isPlaceholder && !isPlaceholderToken(next.value)) {
          ioFlagSpec.declaredInputFile = normalizeEntryRelPath(next.value);
        }
        argTemplate.push({ kind: 'io_input_flag', flag: val, inlineEquals: false });
        pos = next.end;
        continue;
      }
    }

    if (IO_OUTPUT_FLAG_RE.test(val)) {
      const next = readNextCommandToken(text, tok.end, stopQuote, false);
      const nextLooksLikeIoTarget =
        next &&
        !next.stoppedByQuote &&
        !next.unclosedQuote &&
        (next.isPlaceholder ||
          isPlaceholderToken(next.value) ||
          (next.quoted && (DATA_FILE_EXT_RE.test(next.value) || /[\\/]/.test(next.value))) ||
          DATA_FILE_EXT_RE.test(next.value) ||
          /[\\/]/.test(next.value));
      if (nextLooksLikeIoTarget) {
        ioFlagSpec.outputFlag = val;
        if (!next.isPlaceholder && !isPlaceholderToken(next.value)) {
          const relOut = normalizeEntryRelPath(next.value);
          ioFlagSpec.declaredOutputFile = relOut;
          if (relOut && !relOut.startsWith('..') && !isAbsolute(relOut) && DATA_FILE_EXT_RE.test(relOut)) {
            inlineOutputTargets.push(relOut);
          }
        }
        argTemplate.push({ kind: 'io_output_flag', flag: val, inlineEquals: false });
        pos = next.end;
        continue;
      }
    }

    if (/^--[A-Za-z0-9][A-Za-z0-9._-]*(?:=.+)?$/.test(val) || /^-[A-Za-z0-9]$/.test(val)) {
      fixedArgs.push(val);
      argTemplate.push({ kind: 'fixed', value: val });
      pos = tok.end;
      if (!val.includes('=')) {
        const next = readNextCommandToken(text, pos, stopQuote, false);
        const canTakeValue =
          next &&
          !next.stoppedByQuote &&
          !next.unclosedQuote &&
          !next.isPlaceholder &&
          !next.value.startsWith('-') &&
          (next.quoted ||
            /^\d+(?:\.\d+)?$/.test(next.value) ||
            (VALUE_TAKING_OPTION_RE.test(val) &&
              !CJK_CHAR_RE.test(next.value) &&
              !ENTRYPOINT_STOPWORDS.has(next.value.toLowerCase()) &&
              !ENGLISH_PROSE_VERBS.has(next.value.toLowerCase()) &&
              !RUNNER_WORD_RE.test(next.value) &&
              /^[A-Za-z0-9_.:\/\\-]+$/.test(next.value)));
        if (canTakeValue) {
          fixedArgs.push(next.value);
          argTemplate.push({ kind: 'fixed', value: next.value });
          pos = next.end;
        }
      }
      continue;
    }

    if (DATA_FILE_EXT_RE.test(val) && !val.startsWith('-')) {
      const relData = normalizeEntryRelPath(val);
      argTemplate.push({ kind: 'positional_data', value: relData });
      pos = tok.end;
      continue;
    }

    if (
      !tok.quoted &&
      /^[A-Za-z][A-Za-z0-9:_-]{0,30}$/.test(val) &&
      !ENTRYPOINT_STOPWORDS.has(val.toLowerCase()) &&
      !RUNNER_WORD_RE.test(val)
    ) {
      if (!stopQuote && ENGLISH_PROSE_VERBS.has(val.toLowerCase())) break;
      const maxPositionalSubs = stopQuote ? 4 : 2;
      if (positionalSubCount >= maxPositionalSubs) break;
      const ahead = readNextCommandToken(text, tok.end, stopQuote, false);
      const ahead2 = ahead && !ahead.stoppedByQuote && !ahead.unclosedQuote ? readNextCommandToken(text, ahead.end, stopQuote, false) : null;
      const looksLikeEnglishSentence =
        !stopQuote &&
        ahead &&
        !ahead.stoppedByQuote &&
        !ahead.isPlaceholder &&
        !ahead.value.startsWith('-') &&
        !CJK_CHAR_RE.test(ahead.value) &&
        /^[A-Za-z]+$/.test(ahead.value) &&
        (positionalSubCount >= 1 ||
          (ahead2 &&
            !ahead2.stoppedByQuote &&
            !ahead2.value.startsWith('-') &&
            !CJK_CHAR_RE.test(ahead2.value) &&
            /^[A-Za-z]+$/.test(ahead2.value)));
      if (looksLikeEnglishSentence) break;
      fixedArgs.push(val);
      argTemplate.push({ kind: 'fixed', value: val });
      positionalSubCount++;
      pos = tok.end;
      continue;
    }

    break;
  }

  return { fixedArgs, argTemplate, ioFlagSpec, inlineOutputTargets, endPos: pos };
}

function tryResolveExtensionlessNodeScript(root, rawRel) {
  const norm = normalizeEntryRelPath(rawRel);
  if (!norm || /^\d+(?:\.\d+)*$/.test(norm)) return null;
  if (root) {
    const candidates = [norm, `${norm}.mjs`, `${norm}.js`, `${norm}.cjs`, `${norm}.ts`, `${norm}/index.mjs`, `${norm}/index.js`];
    for (const c of candidates) {
      const inside = resolveInside(root, c);
      if (inside && safeIsFile(inside.abs)) return { resolved: inside.rel, exists: true, inside };
    }
  }
  if (/[\\/]/.test(rawRel) || rawRel.startsWith('.')) {
    return { unresolvedPath: norm };
  }
  return null;
}

function parseRunnerCommandAt(text, runtimeRaw, afterRuntimePos, stopQuote = '', root = '', spanStart = 0) {
  const runtimeNorm = String(runtimeRaw || '').toLowerCase();
  const runtime = runtimeNorm.startsWith('node') ? 'node' : runtimeNorm === 'tsx' ? 'tsx' : 'python';
  let pos = afterRuntimePos;
  const runtimeArgs = [];
  let scriptRelResolved = null;

  for (let step = 0; step < 8; step++) {
    const tok = readNextCommandToken(text, pos, stopQuote, true);
    if (!tok || tok.stoppedByQuote) return null;
    if (tok.unclosedQuote) {
      return { unparseable: true, rawSpec: `${runtime} ${tok.value}`.trim(), endPos: tok.end, spanStart };
    }
    if (!tok.quoted && tok.value.startsWith('-')) {
      runtimeArgs.push(unquoteOptionAssign(tok.value));
      pos = tok.end;
      if (!tok.value.includes('=') && /^(?:-r|--require|--import|--loader|--env-file|--conditions|-C|-e|--eval|-m)$/i.test(tok.value)) {
        const argVal = readNextCommandToken(text, pos, stopQuote, false);
        if (argVal && !argVal.stoppedByQuote && !argVal.unclosedQuote) {
          runtimeArgs.push(argVal.value);
          pos = argVal.end;
        }
      }
      continue;
    }
    if (SCRIPT_EXT_RE.test(tok.value)) {
      scriptRelResolved = normalizeEntryRelPath(tok.value);
      pos = tok.end;
    } else if (runtime === 'node' || runtime === 'tsx') {
      const extless = tryResolveExtensionlessNodeScript(root, tok.value);
      if (extless?.resolved) {
        scriptRelResolved = extless.resolved;
        pos = tok.end;
      } else if (extless?.unresolvedPath) {
        const trailing = parseTrailingEntryArgs(text, tok.end, stopQuote);
        return {
          unparseable: true,
          rawSpec: formatEntryRawSpec(runtime, extless.unresolvedPath, trailing.fixedArgs, runtimeArgs),
          unparseableReason: 'EXTENSIONLESS_SCRIPT_NOT_RESOLVED',
          endPos: trailing.endPos,
          spanStart,
        };
      }
    }
    break;
  }

  if (!scriptRelResolved || TEST_FILE_RE.test(scriptRelResolved)) return null;

  const trailing = parseTrailingEntryArgs(text, pos, stopQuote);
  const inside = root ? resolveInside(root, scriptRelResolved) : null;
  const existsInProject = Boolean(inside && safeIsFile(inside.abs));
  const normRel = inside ? inside.rel : scriptRelResolved;
  const rawSpec = formatEntryRawSpec(runtime, normRel, trailing.fixedArgs, runtimeArgs);

  return {
    rawSpec,
    kind: runtime === 'node' || runtime === 'tsx' ? 'node_script' : 'external_script',
    runtime,
    runtimeArgs,
    scriptRelPath: normRel,
    subcommandArgs: [...trailing.fixedArgs],
    fixedArgs: [...trailing.fixedArgs],
    argTemplate: trailing.argTemplate,
    ioFlagSpec: trailing.ioFlagSpec,
    inlineOutputTargets: trailing.inlineOutputTargets,
    existsInProject,
    pathOutOfBounds: Boolean(root && !inside),
    spanStart,
    endPos: trailing.endPos,
  };
}

function isLikelyExecutableScript(root, relPath) {
  if (!root || !relPath) return false;
  const full = join(root, relPath);
  if (!existsSync(full)) return false;
  if (/(?:^|\/)(?:bin|cli|scripts)\//i.test(relPath)) return true;
  if (/(?:^|\/)[^/]*(?:cli|bin|runner|cmd)[^/]*\.(?:mjs|cjs|js|ts|py|sh|ps1)$/i.test(relPath)) return true;
  if (existsSync(join(root, 'package.json'))) {
    try {
      const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
      const bins = typeof pkg?.bin === 'string' ? [pkg.bin] : pkg?.bin && typeof pkg.bin === 'object' ? Object.values(pkg.bin) : [];
      if (bins.some((b) => normalizeEntryRelPath(b) === relPath)) return true;
    } catch {}
  }
  try {
    const src = readFileSync(full, 'utf8');
    if (/^#!/.test(src.trimStart())) return true;
    if (/\bprocess\.argv\b|\bprocess\.stdin\b|\breadFileSync\s*\(\s*0\b/.test(src)) return true;
  } catch {}
  return false;
}

export function extractDeclaredOutputTargets(plainRequest) {
  const text = scrubText(plainRequest).trim();
  if (!text) return [];
  const targets = [];
  const seen = new Set();
  const pushRel = (raw) => {
    const rel = normalizeEntryRelPath(raw);
    if (!rel || rel.startsWith('=') || rel.startsWith('..') || isAbsolute(rel) || TEST_FILE_RE.test(rel) || SOURCE_CODE_EXT_RE.test(rel)) return;
    if (!seen.has(rel)) {
      seen.add(rel);
      targets.push(rel);
    }
  };
  const quotedRe =
    /(?:(?:输出到|写入到|写入|导出到|生成文件|生成|保存到|写至)|(?<![A-Za-z0-9_-])(?:output(?:\s+file)?(?:\s+to)?|write(?:\s+to)?|save(?:\s+to)?))\s*([`"'《「])([^`"'》」\r\n]+?\.(?:json|jsonl|txt|csv|tsv|md|xml|yaml|yml|html|out|log))(?![A-Za-z0-9_.-])[`"'》」]/gi;
  for (const m of text.matchAll(quotedRe)) pushRel(m[2]);

  const bareCnRe =
    /(?:输出到|写入到|写入|导出到|生成文件|生成|保存到|写至)\s*([^\s=`"'《「》」，,。；;：:（）()\[\]【】]+?\.(?:json|jsonl|txt|csv|tsv|md|xml|yaml|yml|html|out|log))(?![A-Za-z0-9_.-])/gi;
  for (const m of text.matchAll(bareCnRe)) pushRel(m[1]);

  const bareEnRe =
    /(?<![A-Za-z0-9_-])(?:output(?:\s+file)?(?:\s+to)?|write(?:\s+to)?|save(?:\s+to)?)\s+([^\s=`"'《「》」，,。；;：:（）()\[\]【】]+?\.(?:json|jsonl|txt|csv|tsv|md|xml|yaml|yml|html|out|log))(?![A-Za-z0-9_.-])/gi;
  for (const m of text.matchAll(bareEnRe)) pushRel(m[1]);

  return targets;
}

export function extractDeclaredEntrypoints(plainRequest, projectDir = '') {
  const text = scrubText(plainRequest).trim();
  if (!text) return [];
  const root = projectDir ? resolve(projectDir) : '';
  const entries = [];
  const seenKey = new Set();
  const addEntry = (item) => {
    const fArgs = Array.isArray(item.fixedArgs) ? item.fixedArgs : Array.isArray(item.subcommandArgs) ? item.subcommandArgs : [];
    const key = `${item.kind}::${item.scriptRelPath || item.rawSpec}::${fArgs.join('\0')}`;
    if (seenKey.has(key)) return;
    seenKey.add(key);
    entries.push({
      id: `ENTRY-${entries.length + 1}`,
      ...item,
      fixedArgs: [...fArgs],
      subcommandArgs: [...fArgs],
    });
  };

  const runnerLeadRe = /(?:^|[\s\u3400-\u9fff，,。；;：:（(\[【`"'「《、及与和])(node(?:\.exe)?|tsx|python3?|py)(?=[ \t])/gi;
  for (const m of text.matchAll(runnerLeadRe)) {
    const leadChar = m[0].length > m[1].length ? m[0][0] : '';
    const stopQuote = leadChar === '`' || leadChar === '"' || leadChar === "'" ? leadChar : leadChar === '「' ? '」' : leadChar === '《' ? '》' : '';
    const afterPos = m.index + m[0].length;
    const parsed = parseRunnerCommandAt(text, m[1], afterPos, stopQuote, root, m.index);
    if (!parsed) continue;
    if (parsed.unparseable) {
      addEntry({
        rawSpec: parsed.rawSpec,
        kind: 'unresolved_command',
        runtime: 'unknown',
        runtimeArgs: [],
        scriptRelPath: null,
        fixedArgs: [],
        existsInProject: false,
        pathOutOfBounds: false,
        spanStart: parsed.spanStart,
        unparseableReason: parsed.unparseableReason || 'UNCLOSED_QUOTE_IN_ENTRYPOINT',
      });
      continue;
    }
    const { endPos, ...entryData } = parsed;
    addEntry(entryData);
  }

  const npmRe = /(?:^|[\s\u3400-\u9fff，,。；;：:（(\[【`"'「《、及与和])(npm\s+run\s+|pnpm\s+(?:run\s+)?|yarn\s+(?:run\s+)?)([A-Za-z0-9:_-]+)/gi;
  for (const m of text.matchAll(npmRe)) {
    const leadChar = m[0].length > (m[1].length + m[2].length) ? m[0][0] : '';
    const stopQuote = leadChar === '`' || leadChar === '"' || leadChar === "'" ? leadChar : '';
    const pmPrefix = String(m[1] || 'npm run ').trim().replace(/\s+/g, ' ');
    const scriptName = String(m[2] || '').trim();
    if (
      !scriptName ||
      /^(?:test|install|add|init|dlx|exec|create)$/i.test(scriptName) ||
      ENTRYPOINT_STOPWORDS.has(scriptName.toLowerCase())
    ) {
      continue;
    }
    let passthrough = { fixedArgs: [], argTemplate: [], ioFlagSpec: {}, inlineOutputTargets: [] };
    const afterNpm = m.index + m[0].length;
    const ddMatch = /^[ \t]+--[ \t]+/.exec(text.slice(afterNpm));
    if (ddMatch) {
      passthrough = parseTrailingEntryArgs(text, afterNpm + ddMatch[0].length, stopQuote);
    }

    let resolvedRel = '';
    let resolvedFixed = [...passthrough.fixedArgs];
    let resolvedRuntimeArgs = [];
    let resolvedArgTemplate = [...passthrough.argTemplate];
    let resolvedIoFlagSpec = { ...passthrough.ioFlagSpec };
    let resolvedInlineOuts = [...passthrough.inlineOutputTargets];
    let existsInProject = false;
    let pathOutOfBounds = false;
    let kind = 'npm_script';
    let runtime = pmPrefix.split(' ')[0].toLowerCase();
    if (root && safeIsFile(join(root, 'package.json'))) {
      try {
        const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
        const cmdStr = typeof pkg?.scripts?.[scriptName] === 'string' ? pkg.scripts[scriptName].trim() : '';
        if (cmdStr) {
          const innerHead = /^(node(?:\.exe)?|tsx|python3?|py)(?=[ \t])/i.exec(cmdStr);
          if (innerHead) {
            const innerParsed = parseRunnerCommandAt(cmdStr, innerHead[1], innerHead[0].length, '', root, m.index);
            if (innerParsed && !innerParsed.unparseable) {
              resolvedRel = innerParsed.scriptRelPath;
              resolvedFixed = [...innerParsed.fixedArgs, ...passthrough.fixedArgs];
              resolvedRuntimeArgs = innerParsed.runtimeArgs || [];
              resolvedArgTemplate = [...(innerParsed.argTemplate || []), ...passthrough.argTemplate];
              resolvedIoFlagSpec = { ...(innerParsed.ioFlagSpec || {}), ...passthrough.ioFlagSpec };
              resolvedInlineOuts = [...new Set([...(innerParsed.inlineOutputTargets || []), ...passthrough.inlineOutputTargets])];
              existsInProject = innerParsed.existsInProject;
              pathOutOfBounds = innerParsed.pathOutOfBounds;
              kind = innerParsed.kind;
              runtime = innerParsed.runtime;
            }
          } else {
            existsInProject = true;
          }
        }
      } catch {}
    }
    const passText = ddMatch ? text.slice(afterNpm, passthrough.endPos).trim() : '';
    addEntry({
      rawSpec: `${pmPrefix} ${scriptName}${passText ? ' ' + passText : ''}`,
      kind,
      runtime,
      runtimeArgs: resolvedRuntimeArgs,
      npmScriptName: scriptName,
      scriptRelPath: resolvedRel || null,
      fixedArgs: resolvedFixed,
      argTemplate: resolvedArgTemplate,
      ioFlagSpec: resolvedIoFlagSpec,
      inlineOutputTargets: resolvedInlineOuts,
      existsInProject,
      pathOutOfBounds,
      spanStart: m.index,
    });
  }

  const hasEntryContext = /(?:入口|命令行|\bcli\b|脚本|运行|执行|启动|entrypoint|command)/i.test(text);
  if (hasEntryContext) {
    const bareQuotedRe = /([`"'「《])([^`"'」》\r\n]+?\.(?:mjs|cjs|js|ts|py|sh|ps1|bat|cmd))([`"'」》])/gi;
    for (const m of text.matchAll(bareQuotedRe)) {
      const inner = m[2].trim();
      if (/^(?:node(?:\.exe)?|tsx|python3?|py|npm|pnpm|yarn)\s+/i.test(inner)) continue;
      const rel = normalizeEntryRelPath(inner);
      if (!rel || TEST_FILE_RE.test(rel)) continue;
      const inside = root ? resolveInside(root, rel) : null;
      const normRel = inside ? inside.rel : rel;
      const trailing = parseTrailingEntryArgs(text, m.index + m[0].length, '');
      if (entries.some((e) => e.scriptRelPath === normRel && (e.fixedArgs || []).join('\0') === trailing.fixedArgs.join('\0'))) continue;
      const existsInProject = Boolean(inside && safeIsFile(inside.abs));
      const before = text.slice(Math.max(0, m.index - 24), m.index);
      const directlyNamedAsEntry = /(?:入口|命令行|\bcli\b|脚本|执行|运行|启动|命令|entrypoint)\s*[:：]?\s*$/i.test(before);
      if (existsInProject ? (directlyNamedAsEntry || isLikelyExecutableScript(root, normRel)) : directlyNamedAsEntry) {
        const isJs = /\.(?:mjs|cjs|js|ts)$/i.test(normRel);
        const runtime = isJs ? 'node' : 'external';
        addEntry({
          rawSpec: isJs ? formatEntryRawSpec('node', normRel, trailing.fixedArgs) : `${normRel}${trailing.fixedArgs.length ? ' ' + trailing.fixedArgs.join(' ') : ''}`,
          kind: isJs ? 'node_script' : 'external_script',
          runtime,
          runtimeArgs: [],
          scriptRelPath: normRel,
          fixedArgs: trailing.fixedArgs,
          argTemplate: trailing.argTemplate,
          ioFlagSpec: trailing.ioFlagSpec,
          inlineOutputTargets: trailing.inlineOutputTargets,
          existsInProject,
          pathOutOfBounds: Boolean(root && !inside),
          spanStart: m.index,
        });
      }
    }

    const bareUnquotedCandidates = [];
    const bareSpacedRe =
      /(?:^|[\s，,。；;：:（(\[【、])([^\s`"'《「》」，,。；;：:（）()\[\]【】]+?\.(?:mjs|cjs|js|ts|py|sh|ps1|bat|cmd))(?=$|[\s，,。；;：:）)\]】`"'、及与和的]|[\u3400-\u9fff])/gi;
    for (const m of text.matchAll(bareSpacedRe)) {
      const tokenStart = m.index + m[0].length - m[1].length;
      bareUnquotedCandidates.push({ relRaw: m[1], tokenStart, tokenEnd: m.index + m[0].length });
    }
    const bareCjkGluedRe =
      /(?:[\u3400-\u9fff])((?:\.{0,2}[\\/])?[A-Za-z0-9_.\-\/\\]+?\.(?:mjs|cjs|js|ts|py|sh|ps1|bat|cmd))(?=$|[\s，,。；;：:）)\]】`"'、及与和的]|[\u3400-\u9fff])/gi;
    for (const m of text.matchAll(bareCjkGluedRe)) {
      const tokenStart = m.index + m[0].length - m[1].length;
      if (!bareUnquotedCandidates.some((c) => c.tokenStart === tokenStart)) {
        bareUnquotedCandidates.push({ relRaw: m[1], tokenStart, tokenEnd: m.index + m[0].length });
      }
    }

    for (const cand of bareUnquotedCandidates) {
      const rel = normalizeEntryRelPath(cand.relRaw);
      if (!rel || TEST_FILE_RE.test(rel)) continue;
      const before24 = text.slice(Math.max(0, cand.tokenStart - 24), cand.tokenStart);
      if (/(?:node(?:\.exe)?|tsx|python3?|py)(?:\s+--?[a-zA-Z0-9_-]+(?:=[^\s'"]+)?)*\s+$/i.test(before24)) continue;
      const inside = root ? resolveInside(root, rel) : null;
      const normRel = inside ? inside.rel : rel;
      const trailing = parseTrailingEntryArgs(text, cand.tokenEnd, '');
      if (entries.some((e) => e.scriptRelPath === normRel && (e.fixedArgs || []).join('\0') === trailing.fixedArgs.join('\0'))) continue;
      const existsInProject = Boolean(inside && safeIsFile(inside.abs));
      const directlyNamedAsEntry = /(?:入口|命令行|\bcli\b|脚本|执行|运行|启动|命令|entrypoint)\s*[:：]?\s*$/i.test(before24);
      if (existsInProject ? (directlyNamedAsEntry || isLikelyExecutableScript(root, normRel)) : directlyNamedAsEntry) {
        const isJs = /\.(?:mjs|cjs|js|ts)$/i.test(normRel);
        const runtime = isJs ? 'node' : 'external';
        addEntry({
          rawSpec: isJs ? formatEntryRawSpec('node', normRel, trailing.fixedArgs) : `${normRel}${trailing.fixedArgs.length ? ' ' + trailing.fixedArgs.join(' ') : ''}`,
          kind: isJs ? 'node_script' : 'external_script',
          runtime,
          runtimeArgs: [],
          scriptRelPath: normRel,
          fixedArgs: trailing.fixedArgs,
          argTemplate: trailing.argTemplate,
          ioFlagSpec: trailing.ioFlagSpec,
          inlineOutputTargets: trailing.inlineOutputTargets,
          existsInProject,
          pathOutOfBounds: Boolean(root && !inside),
          spanStart: cand.tokenStart,
        });
      }
    }
  }

  if (entries.length === 0) {
    const strongCmdRe =
      /(?:现有)?(?:命令行入口|CLI\s*入口|入口命令|执行命令|运行命令)\s*[:：]?\s*(?:([`"'「《])([^`"'」》\r\n]{2,140})[`"'」》]|((?:\.{0,2}[\\/][^\s，,。；;]+)|(?:node(?:\.exe)?|tsx|python3?|py|bash|sh|pwsh|powershell|deno|bun|npm|pnpm|yarn)[ \t]+[^\r\n，,。；;]{1,100}|([a-z][a-z0-9_]*-[a-z0-9_-]{1,30}(?:[ \t]+(?:--?[a-zA-Z0-9_-]+(?:=[^\s，,。；;]+)?|[a-zA-Z][a-zA-Z0-9:_-]{0,30}))*)|([a-z][a-z0-9_-]{1,30}(?:[ \t]+--?[a-zA-Z0-9_-]+(?:=[^\s，,。；;]+)?)+)))/i;
    const weakEntryWithCliShapeRe =
      /(?<![首页模块组件接口路由登录服务菜单弹窗页面])入口\s*[:：]?\s*(?:([`"'「《])((?:\.{0,2}[\\/]|(?:node|tsx|python|bash|sh|pwsh|deno|bun|npm|pnpm|yarn)\s+|[^\r\n`"'」》]*\s--?[a-zA-Z0-9])[^`"'」》\r\n]{1,120})[`"'」》]|((?:\.{0,2}[\\/][^\s，,。；;]+)|(?:node(?:\.exe)?|tsx|python3?|py|bash|sh|pwsh|powershell|deno|bun|npm|pnpm|yarn)[ \t]+[^\r\n，,。；;]{1,100}|([a-z][a-z0-9_-]{1,30}(?:[ \t]+--?[a-zA-Z0-9_-]+(?:=[^\s，,。；;]+)?)+)))/i;
    const um = strongCmdRe.exec(text) || weakEntryWithCliShapeRe.exec(text);
    const rawUnresolved = (um?.[2] || um?.[3] || '').trim();
    const hasStopwordJoin = /\b(?:and|or|to|the|with|for|of)\b/i.test(rawUnresolved) && !/[\\/]/.test(rawUnresolved) && !/--?[a-zA-Z]/.test(rawUnresolved);
    if (rawUnresolved && !/^[\u3400-\u9fff]+$/.test(rawUnresolved) && !hasStopwordJoin) {
      addEntry({
        rawSpec: rawUnresolved,
        kind: 'unresolved_command',
        runtime: 'unknown',
        runtimeArgs: [],
        scriptRelPath: null,
        fixedArgs: [],
        existsInProject: false,
        pathOutOfBounds: false,
        spanStart: um.index,
        unparseableReason: 'UNRESOLVED_DECLARED_COMMAND',
      });
    }
  }

  return entries;
}

function classifyClauseRequirement(clause, idx, platforms) {
  const clean = scrubText(clause).trim();
  const isReadOnlyMeta =
    /^(?:只审核|只审查|只查|只排查|只看|只找原因|先看看问题出在哪|先别动手|暂时不要写代码|不要写代码|禁止修改代码|任何文件都不要动)$/i.test(
      clean,
    );
  if (isReadOnlyMeta) return null;

  const isImmutability =
    /(?:原笔记|原件|原文件|原数据|原来的数据|原有数据|源文件|原输入|原数组|原列表|原始[^\n，,；;]{0,12}(?:数组|数据|文件|输入|列表)).*(?:不动|别动|不要动|不得改|不能改|不改|不得修改|不能修改|不改变|不能改变|保留|不变)|(?:别动|不要动|不得改动|不要改动|不能改动|不改动|不得修改|不能修改|不改变|不能改变|保留|保护).*(?:原笔记|原件|原文件|原数据|原来的数据|原有数据|源文件|原输入|原数组|原列表|原始[^\n，,；;]{0,12}(?:数组|数据|文件|输入|列表))/i.test(
      clean,
    );
  if (isImmutability) {
    return {
      id: `REQ-${idx}`,
      clause: clean,
      kind: 'immutability_preserve_data',
      satisfactionCriteria: `执行前后比对原文件/原数据内容与 SHA-256，确保满足「${clean}」且字节零损坏`,
      forbiddenBehavior: `严禁违反「${clean}」（禁止改写、覆盖或污染原始输入文件与用户既有数据）`,
      verificationMethod: 'before_after_content_hash_comparison',
      impactedPlatforms: [...platforms],
      status: 'PENDING',
    };
  }

  const isNoDuplicate = /(?:重复|两份|多份|多次生成|重复导出|重复提交)/i.test(clean);
  if (isNoDuplicate) {
    return {
      id: `REQ-${idx}`,
      clause: clean,
      kind: 'idempotency_no_duplicate',
      satisfactionCriteria: `连续或重复触发操作后核对最终产物数量、内容与执行计数，确保满足「${clean}」`,
      forbiddenBehavior: `严禁违反「${clean}」（重复触发时禁止产生重复文件、重复条目或重复副作用）`,
      verificationMethod: 'artifact_count_and_repeat_trigger_check',
      impactedPlatforms: [...platforms],
      status: 'PENDING',
    };
  }

  const isFilterOrGuard = /(?:过滤|空标题|空白|拒绝|拦截|不能|禁止|不得|别|不要|排除|校验|防止)/i.test(clean);
  if (isFilterOrGuard) {
    return {
      id: `REQ-${idx}`,
      clause: clean,
      kind: 'filter_or_constraint',
      satisfactionCriteria: `正常合法输入完整通过，触发「${clean}」边界的输入被准确过滤或安全拦截`,
      forbiddenBehavior: /(?:不能|禁止|不得|别|不要)/.test(clean) ? `严禁违反「${clean}」` : null,
      verificationMethod: 'positive_and_negative_io_assertion',
      impactedPlatforms: [...platforms],
      status: 'PENDING',
    };
  }

  return {
    id: `REQ-${idx}`,
    clause: clean,
    kind: 'functional_goal',
    satisfactionCriteria: `在目标运行入口真实执行并读回结果，确认达成「${clean}」`,
    forbiddenBehavior: null,
    verificationMethod: 'real_entry_readback_assertion',
    impactedPlatforms: [...platforms],
    status: 'PENDING',
  };
}

function stripDeclaredEntriesAndOutputs(rawText, declaredEntrypoints = [], declaredOutputTargets = []) {
  let residual = String(rawText || '').replace(/\\/g, '/');
  for (const e of declaredEntrypoints || []) {
    if (e.rawSpec) residual = residual.split(e.rawSpec.replace(/\\/g, '/')).join(' ');
    if (e.scriptRelPath) residual = residual.split(e.scriptRelPath.replace(/\\/g, '/')).join(' ');
    for (const s of e.fixedArgs || e.subcommandArgs || []) residual = residual.split(String(s)).join(' ');
    for (const s of e.runtimeArgs || []) residual = residual.split(String(s)).join(' ');
    for (const t of e.argTemplate || []) {
      if (t.raw) residual = residual.split(String(t.raw)).join(' ');
      if (t.flag) residual = residual.split(String(t.flag)).join(' ');
      if (t.value) residual = residual.split(String(t.value).replace(/\\/g, '/')).join(' ');
    }
    if (e.ioFlagSpec?.declaredInputFile) residual = residual.split(e.ioFlagSpec.declaredInputFile.replace(/\\/g, '/')).join(' ');
    if (e.ioFlagSpec?.declaredOutputFile) residual = residual.split(e.ioFlagSpec.declaredOutputFile.replace(/\\/g, '/')).join(' ');
  }
  for (const o of declaredOutputTargets || []) {
    residual = residual.split(String(o).replace(/\\/g, '/')).join(' ');
  }
  return residual;
}

const CUSTOM_ACTION_CHAR_RE = /(?:转|大|小|加|减|乘|除|折|算|排|序|换|替|拆|合|拼|截|补|格|式|密|编|解|译|统|计|汇|总|筛|选|匹|配|校|验|压|缩|前|后|缀|分|组|脱|敏|反|逆|去|滤|留|只|仅|按|改|变|升|降|纯|非|无|含|带|中|英|数|字|符|首|尾|顶|热|新|旧|公|私|付|免|活|审|精|简|摘|要|预|览|法|效|常|高|低|长|短|全|半|繁|多|单|双|独)/;

function stripNeutralDomainObjectBeforeExport(text) {
  return String(text || '').replace(/的([\u4e00-\u9fa5]{1,2})(?=(?:导出|输出|清理|生成|保存|同步|写入|功能|逻辑))/g, (full, noun) =>
    CUSTOM_ACTION_CHAR_RE.test(noun) ? full : '的',
  );
}

function isPureEntryHeaderSegment(seg, declaredEntrypoints = [], declaredOutputTargets = []) {
  const s = String(seg || '').trim();
  if (!s) return false;
  if (!/^(?:修复|修改|改进|优化|调整|开发|实现|新增|创建|补齐|处理|只审核|审核|检查)/.test(s)) return false;
  if (/(?:过滤|空标题|空白|重复|原笔记|原件|原数据|保留|不改动|不得改动)/.test(s)) return false;
  let residual = stripNeutralDomainObjectBeforeExport(stripDeclaredEntriesAndOutputs(s, declaredEntrypoints, declaredOutputTargets));
  residual = residual
    .replace(/(?:修复|修改|改进|优化|调整|开发|实现|新增|创建|补齐|处理|只审核|审核|检查|现有|当前|本地|命令行版|命令行|入口|脚本|运行|执行|写入到|写入|输出到|导出到|导出|保存到|生成文件|生成|文件|功能|逻辑|模块|问题|流程|数据|笔记|记录|清单|标题|标签|联系人|字幕|条目|内容|结果|书签|订单|日程|账目|档案|数组|文本|文档|文章|菜单|菜谱|商品|目录|行|工具库|清理|安卓|网页版|网页端|网页|电脑端|桌面版|桌面端|服务端|后端|三端|全端|的|和|与|及|并|\bnode(?:\.exe)?\b|\btsx\b|\bnpm\b|\bpnpm\b|\byarn\b|\brun\b|\bcli\b|\bexport\b|\boutput\b|\bwrite\b|\bto\b|\bfix\b)/gi, '')
    .replace(/[\s，,。；;：:（）()\[\]【】`"'《》「」<>、._\-/\\]+/g, '');
  return residual.length === 0;
}

const DEFERRED_PHASE_CLAUSE_RE = /(?:等之后|之后再|后续再|下一阶段再|第二阶段再|二期再|暂缓|后续版本再|先不做|留到下一阶段|放到下一阶段)/;

export function splitClausesRespectingBrackets(text) {
  const src = String(text || '');
  const openToClose = { '(': ')', '（': '）', '[': ']', '【': '】', '《': '》', '「': '」' };
  const closeSet = new Set(Object.values(openToClose));
  const quotePairs = { '"': '"', '\'': '\'', '`': '`', '“': '”', '‘': '’' };
  const stack = [];
  const pieces = [];
  let buf = '';
  const flush = () => {
    const t = buf.trim();
    if (t.length >= 2) pieces.push(t);
    buf = '';
  };
  const conjRe = /^(?:并且|同时|还要|以及|而且|并确保)/;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    const top = stack.length > 0 ? stack[stack.length - 1] : null;
    if (top && ch === top) {
      stack.pop();
      buf += ch;
      continue;
    }
    const inSymmetricQuote = top === '"' || top === '\'' || top === '`';
    if (inSymmetricQuote) {
      if (ch === '\\' && i + 1 < src.length) {
        buf += ch + src[++i];
        continue;
      }
      buf += ch;
      continue;
    }
    if (openToClose[ch]) {
      stack.push(openToClose[ch]);
      buf += ch;
      continue;
    }
    if (quotePairs[ch]) {
      stack.push(quotePairs[ch]);
      buf += ch;
      continue;
    }
    if (closeSet.has(ch)) {
      buf += ch;
      continue;
    }
    if (stack.length === 0) {
      if (/[，,。；;！!\n]/.test(ch)) {
        flush();
        continue;
      }
      const cm = conjRe.exec(src.slice(i));
      if (cm) {
        flush();
        i += cm[0].length - 1;
        continue;
      }
    }
    buf += ch;
  }
  flush();
  return pieces;
}

export function extractVerifiableRequirements(plainRequest, route, platforms, declaredEntrypoints = null, declaredOutputTargets = null) {
  const clean = scrubText(plainRequest).trim();
  if (!clean) return [];
  const eps = Array.isArray(declaredEntrypoints) ? declaredEntrypoints : extractDeclaredEntrypoints(clean);
  const outs = Array.isArray(declaredOutputTargets) ? declaredOutputTargets : extractDeclaredOutputTargets(clean);
  const rawSegments = splitClausesRespectingBrackets(clean);

  const filteredSegments = rawSegments.filter((seg) => {
    if (
      /^(?:只排查原因|暂时不要写代码|先看看问题出在哪|先别动手|只找原因|任何文件都不要动|禁止修改代码|先不要改代码|继续上次任务)$/i.test(
        seg,
      )
    ) {
      return false;
    }
    return true;
  });

  let effectiveClauses = filteredSegments;
  if (filteredSegments.length >= 2) {
    const first = filteredSegments[0];
    if (isPureEntryHeaderSegment(first, eps, outs)) {
      effectiveClauses = filteredSegments.slice(1);
    }
  }

  if (effectiveClauses.length === 0 && route === 'read-only-investigation') {
    return [
      {
        id: 'REQ-1',
        clause: clean,
        kind: 'read_only_investigation',
        satisfactionCriteria: '在只读隔离前提下完成问题定位与证据输出，原项目全部文件 SHA-256 零变化',
        forbiddenBehavior: '严禁修改、新增、重命名或删除原项目任何文件',
        verificationMethod: 'source_hash_zero_diff',
        impactedPlatforms: [...platforms],
        status: 'PENDING',
      },
    ];
  }

  const requirements = [];
  for (const seg of effectiveClauses) {
    const segPlatformsRaw = detectImpactedPlatforms(seg, '').filter((p) => p !== 'desktop-or-cli');
    const segPlatforms =
      segPlatformsRaw.length > 0 && Array.isArray(platforms) && platforms.length > 0
        ? segPlatformsRaw.filter((p) => platforms.includes(p))
        : [];
    const effectivePlatforms = segPlatforms.length > 0 ? segPlatforms : [...platforms];
    const item = classifyClauseRequirement(seg, requirements.length + 1, effectivePlatforms);
    if (item) {
      if (DEFERRED_PHASE_CLAUSE_RE.test(seg)) {
        item.status = 'DEFERRED';
        item.deferredReason = '需求明确声明分期延后处理';
        item.deferredPhase = 'phase-2';
      }
      requirements.push(item);
    }
  }
  if (requirements.length === 0) {
    const isDeferred = DEFERRED_PHASE_CLAUSE_RE.test(clean);
    requirements.push({
      id: 'REQ-1',
      clause: clean,
      kind: 'functional_goal',
      satisfactionCriteria: `在目标运行入口真实执行并读回结果，确认达成「${clean}」`,
      forbiddenBehavior: null,
      verificationMethod: 'real_entry_readback_assertion',
      impactedPlatforms: [...platforms],
      status: isDeferred ? 'DEFERRED' : 'PENDING',
      ...(isDeferred ? { deferredReason: '需求明确声明分期延后处理', deferredPhase: 'phase-2' } : {}),
    });
  }
  return requirements;
}

function buildAutoExamples(plainRequest, route, platforms, requirements) {
  const positive = [];
  const negative = [];
  if (route === 'read-only-investigation') {
    positive.push(`在只读隔离模式下完成对「${platforms.join(' / ')}」的问题分析并输出可复核证据，原项目源码字节零修改`);
    negative.push('任何试图修改、覆盖、新增或删除原项目文件的操作必须被拦截并保全原件');
  } else {
    positive.push(`在「${platforms.join(' / ')}」上实现并验证需求目标，合法输入产出预期可见结果且零运行时异常`);
    negative.push('非法、空值或越界输入必须被明确拒绝或安全处理，原数据零损坏');
  }
  for (const req of requirements) {
    if (req.kind === 'read_only_investigation') continue;
    if (req.kind === 'idempotency_no_duplicate') {
      positive.push(`按需求约束验证正例条件（${req.id}）：单次触发正常生成目标结果，满足「${req.clause}」`);
      negative.push(`按需求约束验证反例条件（${req.id}）：连续重复触发操作时，「${req.clause}」生效，产物数量不重复增加`);
    } else if (req.kind === 'immutability_preserve_data') {
      positive.push(`按需求约束验证正例条件（${req.id}）：执行前后对比原始内容与哈希一致，满足「${req.clause}」`);
      negative.push(`按需求约束验证反例条件（${req.id}）：任何企图改写原始输入或破坏既有数据的行为被阻止（「${req.clause}」）`);
    } else if (req.kind === 'filter_or_constraint') {
      positive.push(`按需求约束验证正例条件（${req.id}）：满足「${req.clause}」前提的正常输入应完整通过`);
      negative.push(`按需求约束验证反例条件（${req.id}）：「${req.clause}」对应的违规或空白输入被准确拦截或过滤`);
    } else {
      positive.push(`按需求约束验证正例条件（${req.id}）：真实入口运行验证「${req.clause}」达成预期结果`);
    }
  }
  return { positive, negative };
}

export function generateOnePageContract({
  projectDir,
  taskId = `task-${Date.now()}`,
  plainRequest,
  platforms,
  positiveCases = [],
  negativeCases = [],
  forbidden,
  amend = false,
  eventId = '',
}) {
  if (!projectDir || !String(projectDir).trim()) throw new Error('INTAKE_MISSING_PROJECT_DIR');
  const reqText = String(plainRequest || '').trim();
  if (!reqText) throw new Error('INTAKE_MISSING_PLAIN_REQUEST');

  const root = resolve(projectDir);
  if (amend) {
    const existingLocal = join(root, '.audit', `contract-${taskId}.json`);
    const existingRo = join(resolveStudioAuditDir(root, true), `contract-${taskId}.json`);
    if (existsSync(existingLocal) || existsSync(existingRo)) {
      return amendOnePageContract({
        projectDir: root,
        taskId,
        additionalRequest: reqText,
        platforms,
        positiveCases,
        negativeCases,
        forbidden,
        eventId,
      });
    }
  }

  const route = selectPlaybookRoute(reqText);
  const readOnly = detectReadOnlyConstraint(reqText) || route === 'read-only-investigation';
  const resolvedPlatforms =
    Array.isArray(platforms) && platforms.length ? [...new Set(platforms)] : detectImpactedPlatforms(reqText, root);
  const declaredEntrypoints = extractDeclaredEntrypoints(reqText, root);
  const declaredOutputTargets = [
    ...new Set([
      ...extractDeclaredOutputTargets(reqText),
      ...declaredEntrypoints.flatMap((e) => (Array.isArray(e.inlineOutputTargets) ? e.inlineOutputTargets : [])),
    ]),
  ];
  const requirements = extractVerifiableRequirements(reqText, route, resolvedPlatforms, declaredEntrypoints, declaredOutputTargets);
  const autoEx = buildAutoExamples(reqText, route, resolvedPlatforms, requirements);

  const clauseForbiddens = requirements.map((r) => r.forbiddenBehavior).filter(Boolean);
  const defaultForbidden = [
    '只补内部健壮性，未经明确要求或外部平台/场所强制，不得擅自增设用户操作、确认步骤、模式、策略、参数、开关或固定等待',
    '未经授权不得连接或发布生产环境',
    '不得破坏用户既有数据或其他并发窗口改动',
    '不得跳过失败检查（SKIP/TODO）或伪造通过证据',
  ];
  const baseForbidden =
    Array.isArray(forbidden) && forbidden.length
      ? [...new Set([...clauseForbiddens, ...forbidden])]
      : [...new Set([...clauseForbiddens, ...defaultForbidden])];
  if (readOnly && !baseForbidden.some((x) => /只读审计约束/.test(x))) {
    baseForbidden.unshift('只读审计约束：禁止修改、重命名或删除任何被审源码文件');
  }

  const sourceSnapshotBefore = collectProjectSourceHashes(root);
  const auditDir = resolveStudioAuditDir(root, readOnly);
  const auditRelHint = readOnly ? auditDir : '.audit';
  const nowIso = new Date().toISOString();
  const contract = {
    schema: 4,
    revision: 1,
    taskId,
    createdAt: nowIso,
    updatedAt: nowIso,
    plainRequest: scrubText(reqText),
    requestHistory: [{ revision: 1, at: nowIso, request: scrubText(reqText), eventId: eventId || null }],
    appliedEventIds: eventId ? [String(eventId)] : [],
    selectedPlaybook: route,
    readOnly,
    auditDir,
    declaredEntrypoints,
    declaredOutputTargets,
    requirements,
    supersededVerifyPassHashes: [],
    visibleOutcomes: readOnly
      ? [
          `只读完成审计任务：${scrubText(reqText)}`,
          `覆盖目标平台（${resolvedPlatforms.join(', ')}）并留存只读复核报告，被审源码 SHA-256 零变化`,
        ]
      : [
          `实现并逐条验证需求目标（共 ${requirements.length} 项）：${scrubText(reqText)}`,
          `目标平台（${resolvedPlatforms.join(', ')}）正反例与历史回归自动化验证通过，候选冻结清单与验收证据一致`,
        ],
    forbiddenActions: baseForbidden,
    impactedPlatforms: resolvedPlatforms,
    examples: {
      positive: positiveCases.length ? positiveCases : autoEx.positive,
      negative: negativeCases.length ? negativeCases : autoEx.negative,
    },
    sourceSnapshotBefore,
    requiredEvidence: readOnly
      ? [
          `审计前后源码 SHA-256 零修改核验清单 (${auditRelHint}/contract-${taskId}.json)`,
          `只读核查命令原始输出与退出码记录 (${auditRelHint}/verify-pass-${taskId}.json 或 verify-unexecuted-${taskId}.json)`,
        ]
      : [
          '冻结候选全部构建输入 SHA-256 清单 (.audit/frozen-candidate.json)',
          '确切目标用例与仓库回归集真实通过记录 (.audit/verify-pass-*.json，零 SKIP/TODO)',
          '若发生缺陷修复，保留首败红灯、修后绿灯与重新引入错误必败的反事实校核记录',
        ],
    responsibilityMatrix: [
      { responsibility: '需求转逐条可验合同与追加修订', entry: 'studio-engine.mjs intake [--amend]', onFailure: '缺失目标或项目路径时非零阻断，追加限制自动废止旧验证结论' },
      { responsibility: '多窗口隔离与租约锁', entry: 'studio-engine.mjs acquire-lease / release-lease', onFailure: 'RESOURCE_BUSY 拒绝抢占活租约，旧代次 FENCING_TOKEN_SUPERSEDED 拒写' },
      { responsibility: '先整理除草后冻结与防跳过/防复发验证', entry: 'studio-engine.mjs freeze-and-verify', onFailure: 'SKIP/TODO、零通过、漏跑首败目标、旧错复发或验后改码立即非零阻断' },
      { responsibility: '断线检查点与外部结果先核对', entry: 'studio-engine.mjs checkpoint / resume', onFailure: '先核对已落地外部结果防重复操作，漂移项强制重验' },
      { responsibility: '缺陷转回归与反事实重引入校核', entry: 'studio-engine.mjs backfill-lesson / sync-regressions', onFailure: '缺首败/修后证据、跑错文件、仅查语法或恢复旧错未报警时拒绝闭环' },
      { responsibility: '整单交付完整性裁决与自动返工', entry: 'studio-engine.mjs verify-delivery / auto-cycle', onFailure: '漏验任一需求项、未建单、改后旧日志或权限缺口一律阻断交付' },
    ],
  };

  mkdirSync(auditDir, { recursive: true });
  const jsonPath = join(auditDir, `contract-${taskId}.json`);
  const mdPath = join(auditDir, `contract-${taskId}.md`);
  atomicWriteJson(jsonPath, contract);
  writeContractMarkdown(mdPath, contract);

  const sourceSnapshotAfter = collectProjectSourceHashes(root);
  const mutated = diffHashMaps(sourceSnapshotBefore, sourceSnapshotAfter);
  if (mutated.drifted.length > 0) {
    throw new Error(`INTAKE_MUTATED_SOURCE:${mutated.drifted.join(',')}`);
  }
  return { contract, jsonPath, mdPath, auditDir, sourceUnchanged: true };
}

function writeContractMarkdown(mdPath, contract) {
  const md = [
    `# 一页验收单：${contract.taskId} (rev ${contract.revision || 1})`,
    `- **原始需求**：${contract.plainRequest}`,
    `- **自动匹配剧本**：\`${contract.selectedPlaybook}\`（只读约束：${contract.readOnly ? '是' : '否'}）`,
    `- **影响平台**：${contract.impactedPlatforms.join(', ')}`,
    ...(Array.isArray(contract.declaredEntrypoints) && contract.declaredEntrypoints.length
      ? [`- **显式指定交付入口**：${contract.declaredEntrypoints.map((e) => `\`${e.rawSpec}\` (${e.existsInProject ? '存在' : '缺失'})`).join('、')}`]
      : []),
    ...(Array.isArray(contract.declaredOutputTargets) && contract.declaredOutputTargets.length
      ? [`- **显式声明输出目标**：${contract.declaredOutputTargets.map((t) => `\`${t}\``).join('、')}`]
      : []),
    '## 逐条可验证需求',
    ...(contract.requirements || []).map(
      (r) =>
        `- **${r.id}** [${r.kind}${r.status === 'DEFERRED' ? ` · DEFERRED/${r.deferredPhase || 'phase-2'}` : ''}]：${r.clause}（满足条件：${r.satisfactionCriteria}；验证方式：\`${r.verificationMethod}\`${r.status === 'DEFERRED' && r.deferredReason ? `；延后原因：${r.deferredReason}` : ''}）`,
    ),
    '## 可见结果',
    ...contract.visibleOutcomes.map((x) => `- ${x}`),
    '## 禁止行为',
    ...contract.forbiddenActions.map((x) => `- ${x}`),
    '## 正反例',
    ...contract.examples.positive.map((x) => `- [正例] ${x}`),
    ...contract.examples.negative.map((x) => `- [反例] ${x}`),
    '## 责任入口与失败处置',
    ...contract.responsibilityMatrix.map((r) => `- **${r.responsibility}** → \`${r.entry}\`（失败处置：${r.onFailure}）`),
  ].join('\n');
  writeFileSync(mdPath, `${md}\n`, 'utf8');
}

function findExistingContract(root, taskId) {
  const roDir = resolveStudioAuditDir(root, true);
  const roPath = join(roDir, `contract-${taskId}.json`);
  if (existsSync(roPath)) {
    return { auditDir: roDir, jsonPath: roPath, contract: JSON.parse(readFileSync(roPath, 'utf8')) };
  }
  const rwDir = resolveStudioAuditDir(root, false);
  const rwPath = join(rwDir, `contract-${taskId}.json`);
  if (existsSync(rwPath)) {
    return { auditDir: rwDir, jsonPath: rwPath, contract: JSON.parse(readFileSync(rwPath, 'utf8')) };
  }
  return null;
}

export function amendOnePageContract({
  projectDir,
  taskId,
  additionalRequest,
  platforms,
  positiveCases = [],
  negativeCases = [],
  forbidden = [],
  eventId = '',
}) {
  if (!projectDir || !taskId) throw new Error('AMEND_MISSING_PROJECT_OR_TASK');
  const addText = String(additionalRequest || '').trim();
  if (!addText) throw new Error('AMEND_MISSING_ADDITIONAL_REQUEST');
  const root = resolve(projectDir);
  const found = findExistingContract(root, taskId);
  if (!found) {
    return generateOnePageContract({
      projectDir: root,
      taskId,
      plainRequest: addText,
      platforms,
      positiveCases,
      negativeCases,
      forbidden,
      eventId,
    });
  }

  const prev = found.contract;
  const cleanAdd = scrubText(addText);
  const appliedEvents = Array.isArray(prev.appliedEventIds) ? prev.appliedEventIds : [];
  const history = Array.isArray(prev.requestHistory) ? prev.requestHistory : [];
  if ((eventId && appliedEvents.includes(String(eventId))) || history.some((h) => h && h.request === cleanAdd)) {
    return {
      ok: true,
      deduplicated: true,
      contract: prev,
      jsonPath: found.jsonPath,
      mdPath: join(found.auditDir, `contract-${taskId}.md`),
      auditDir: found.auditDir,
    };
  }

  const addReadOnly = detectReadOnlyConstraint(addText);
  const nextReadOnly = Boolean(prev.readOnly || addReadOnly);
  const nextRoute = nextReadOnly ? 'read-only-investigation' : prev.selectedPlaybook;
  const addPlatforms =
    Array.isArray(platforms) && platforms.length ? platforms : detectImpactedPlatforms(addText, root);
  const mergedPlatforms = [
    ...new Set(
      [...(prev.impactedPlatforms || []), ...addPlatforms].filter(
        (p, _, arr) => p !== 'desktop-or-cli' || arr.every((x) => x === 'desktop-or-cli'),
      ),
    ),
  ];

  const existingReqs = Array.isArray(prev.requirements) ? [...prev.requirements] : [];
  const addedEntrypoints = extractDeclaredEntrypoints(addText, root);
  const mergedEntrypoints = [...(Array.isArray(prev.declaredEntrypoints) ? prev.declaredEntrypoints : [])];
  for (const ep of addedEntrypoints) {
    if (!mergedEntrypoints.some((x) => x.scriptRelPath === ep.scriptRelPath && x.rawSpec === ep.rawSpec)) {
      mergedEntrypoints.push({ ...ep, id: `ENTRY-${mergedEntrypoints.length + 1}` });
    }
  }
  const mergedOutputTargets = [
    ...new Set([
      ...(Array.isArray(prev.declaredOutputTargets) ? prev.declaredOutputTargets : []),
      ...extractDeclaredOutputTargets(addText),
      ...addedEntrypoints.flatMap((e) => (Array.isArray(e.inlineOutputTargets) ? e.inlineOutputTargets : [])),
    ]),
  ];
  const addedReqsRaw = extractVerifiableRequirements(addText, nextRoute, mergedPlatforms, mergedEntrypoints, mergedOutputTargets);
  const addedReqs = [];
  for (const r of addedReqsRaw) {
    if (!existingReqs.some((er) => er.clause === r.clause)) {
      addedReqs.push({
        ...r,
        id: `REQ-${existingReqs.length + addedReqs.length + 1}`,
        addedInRevision: (Number(prev.revision) || 1) + 1,
        status: 'PENDING',
      });
    }
  }
  const allReqs = [...existingReqs, ...addedReqs];
  const addEx = buildAutoExamples(addText, nextRoute, mergedPlatforms, addedReqs);
  const newForbiddens = [
    ...addedReqs.map((r) => r.forbiddenBehavior).filter(Boolean),
    ...(Array.isArray(forbidden) ? forbidden : []),
  ];
  if (nextReadOnly && !newForbiddens.some((x) => /只读审计约束/.test(x)) && !(prev.forbiddenActions || []).some((x) => /只读审计约束/.test(x))) {
    newForbiddens.unshift('只读审计约束：禁止修改、重命名或删除任何被审源码文件');
  }

  const nextRevision = (Number(prev.revision) || 1) + 1;
  const nowIso = new Date().toISOString();
  const targetAuditDir = resolveStudioAuditDir(root, nextReadOnly);
  mkdirSync(targetAuditDir, { recursive: true });

  const supersededHashes = [...(prev.supersededVerifyPassHashes || [])];
  for (const dirCandidate of [found.auditDir, targetAuditDir]) {
    const vpPath = join(dirCandidate, `verify-pass-${taskId}.json`);
    if (existsSync(vpPath)) {
      const vpSha = sha256File(vpPath);
      if (vpSha && !supersededHashes.includes(vpSha)) supersededHashes.push(vpSha);
      try {
        const vpDoc = JSON.parse(readFileSync(vpPath, 'utf8'));
        vpDoc.supersededByContractRevision = nextRevision;
        vpDoc.supersededAt = nowIso;
        vpDoc.validForCurrentContract = false;
        atomicWriteJson(vpPath, vpDoc);
      } catch {}
    }
  }

  const updated = {
    ...prev,
    schema: 4,
    revision: nextRevision,
    updatedAt: nowIso,
    plainRequest: `${prev.plainRequest}；【补充约束 rev${nextRevision}】${cleanAdd}`,
    requestHistory: [...history, { revision: nextRevision, at: nowIso, request: cleanAdd, eventId: eventId || null }],
    appliedEventIds: eventId ? [...appliedEvents, String(eventId)] : appliedEvents,
    selectedPlaybook: nextRoute,
    readOnly: nextReadOnly,
    auditDir: targetAuditDir,
    impactedPlatforms: mergedPlatforms,
    declaredEntrypoints: mergedEntrypoints,
    declaredOutputTargets: mergedOutputTargets,
    requirements: allReqs,
    forbiddenActions: [...new Set([...newForbiddens, ...(prev.forbiddenActions || [])])],
    examples: {
      positive: [...new Set([...(prev.examples?.positive || []), ...positiveCases, ...addEx.positive])],
      negative: [...new Set([...(prev.examples?.negative || []), ...negativeCases, ...addEx.negative])],
    },
    supersededVerifyPassHashes: supersededHashes,
  };

  const jsonPath = join(targetAuditDir, `contract-${taskId}.json`);
  const mdPath = join(targetAuditDir, `contract-${taskId}.md`);
  atomicWriteJson(jsonPath, updated);
  writeContractMarkdown(mdPath, updated);
  recordTaskInteractionEvent({
    projectDir: root,
    taskId,
    auditDir: targetAuditDir,
    kind: 'boss_amendment',
    detail: cleanAdd,
    eventId: eventId || '',
  });
  return {
    ok: true,
    deduplicated: false,
    contract: updated,
    addedRequirements: addedReqs,
    invalidatedPreviousVerifyPass: supersededHashes.length > (prev.supersededVerifyPassHashes || []).length,
    jsonPath,
    mdPath,
    auditDir: targetAuditDir,
  };
}

export function deferContractRequirements({ projectDir, taskId, reqIds, reason, phase = 'phase-2' }) {
  if (!projectDir || !taskId) throw new Error('DEFER_MISSING_PROJECT_OR_TASK');
  const ids = (Array.isArray(reqIds) ? reqIds : String(reqIds || '').split(','))
    .map((s) => String(s || '').trim())
    .filter(Boolean);
  if (ids.length === 0) throw new Error('DEFER_MISSING_REQ_IDS');
  const cleanReason = scrubText(String(reason || '').trim());
  if (!cleanReason) throw new Error('DEFER_MISSING_REASON');
  const cleanPhase = scrubText(String(phase || 'phase-2').trim()) || 'phase-2';

  const root = resolve(projectDir);
  const found = findExistingContract(root, taskId);
  if (!found) throw new Error(`DEFER_CONTRACT_NOT_FOUND:${taskId}`);
  const prev = found.contract;
  const reqs = Array.isArray(prev.requirements) ? prev.requirements.map((r) => ({ ...r })) : [];
  const idSet = new Set(ids);
  const missingIds = ids.filter((id) => !reqs.some((r) => r.id === id));
  if (missingIds.length > 0) throw new Error(`DEFER_UNKNOWN_REQ_IDS:${missingIds.join(',')}`);

  const nowIso = new Date().toISOString();
  for (const r of reqs) {
    if (idSet.has(r.id)) {
      r.status = 'DEFERRED';
      r.deferredReason = cleanReason;
      r.deferredPhase = cleanPhase;
      r.deferredAt = nowIso;
    }
  }

  const nextRevision = (Number(prev.revision) || 1) + 1;
  const supersededHashes = [...(prev.supersededVerifyPassHashes || [])];
  const vpPath = join(found.auditDir, `verify-pass-${taskId}.json`);
  if (existsSync(vpPath)) {
    const vpSha = sha256File(vpPath);
    if (vpSha && !supersededHashes.includes(vpSha)) supersededHashes.push(vpSha);
    try {
      const vpDoc = JSON.parse(readFileSync(vpPath, 'utf8'));
      vpDoc.supersededByContractRevision = nextRevision;
      vpDoc.supersededAt = nowIso;
      vpDoc.validForCurrentContract = false;
      atomicWriteJson(vpPath, vpDoc);
    } catch {}
  }

  const history = Array.isArray(prev.requestHistory) ? prev.requestHistory : [];
  const updated = {
    ...prev,
    revision: nextRevision,
    updatedAt: nowIso,
    requirements: reqs,
    supersededVerifyPassHashes: supersededHashes,
    requestHistory: [
      ...history,
      { revision: nextRevision, at: nowIso, action: 'defer', reqIds: ids, reason: cleanReason, phase: cleanPhase },
    ],
  };

  const jsonPath = join(found.auditDir, `contract-${taskId}.json`);
  const mdPath = join(found.auditDir, `contract-${taskId}.md`);
  atomicWriteJson(jsonPath, updated);
  writeContractMarkdown(mdPath, updated);
  return {
    ok: true,
    taskId,
    revision: nextRevision,
    deferredReqIds: ids,
    phase: cleanPhase,
    reason: cleanReason,
    contract: updated,
    jsonPath,
    mdPath,
    auditDir: found.auditDir,
    supersededVerifyPassHashes: supersededHashes,
  };
}

export function recordTaskInteractionEvent({
  projectDir,
  taskId,
  auditDir = '',
  kind = 'tech_question',
  detail = '',
  eventId = '',
}) {
  if (!projectDir || !taskId) throw new Error('INTERACTION_EVENT_ARGS_REQUIRED');
  const root = resolve(projectDir);
  const existing = findExistingContract(root, taskId);
  const dir = auditDir || existing?.auditDir || resolveStudioAuditDir(root, Boolean(existing?.contract?.readOnly));
  mkdirSync(dir, { recursive: true });
  const ledgerPath = join(dir, `interaction-ledger-${taskId}.jsonl`);
  if (eventId && existsSync(ledgerPath)) {
    const lines = readFileSync(ledgerPath, 'utf8').split(/\r?\n/).filter(Boolean);
    for (const line of lines) {
      try {
        const parsed = JSON.parse(line);
        if (parsed?.eventId === eventId) return { ok: true, deduplicated: true, ledgerPath };
      } catch {}
    }
  }
  const entry = {
    taskId,
    kind: String(kind || 'tech_question'),
    detail: scrubText(String(detail || '')),
    eventId: eventId || null,
    at: new Date().toISOString(),
  };
  appendFileSync(ledgerPath, `${JSON.stringify(entry)}\n`, 'utf8');
  return { ok: true, deduplicated: false, ledgerPath, entry };
}

export function readTaskInteractionMetrics(auditDir, taskId, overrides = {}) {
  let humanRelayCount = 0;
  let midTaskTechQuestions = 0;
  let bossAmendmentCount = 0;
  let permissionPromptCount = 0;
  let totalEvents = 0;
  const ledgerPath = auditDir ? join(auditDir, `interaction-ledger-${taskId}.jsonl`) : '';
  if (ledgerPath && existsSync(ledgerPath)) {
    const lines = readFileSync(ledgerPath, 'utf8').split(/\r?\n/).filter(Boolean);
    for (const line of lines) {
      try {
        const ev = JSON.parse(line);
        totalEvents += 1;
        if (ev?.kind === 'human_relay') humanRelayCount += 1;
        else if (ev?.kind === 'tech_question') midTaskTechQuestions += 1;
        else if (ev?.kind === 'boss_amendment') bossAmendmentCount += 1;
        else if (ev?.kind === 'permission_prompt') permissionPromptCount += 1;
      } catch {}
    }
  }
  if (typeof overrides.humanRelayCount === 'number' && overrides.humanRelayCount > 0) {
    humanRelayCount = Math.max(humanRelayCount, Math.floor(overrides.humanRelayCount));
  }
  if (typeof overrides.midTaskTechQuestions === 'number' && overrides.midTaskTechQuestions > 0) {
    midTaskTechQuestions = Math.max(midTaskTechQuestions, Math.floor(overrides.midTaskTechQuestions));
  }
  return {
    humanRelayCount,
    midTaskTechQuestions,
    bossAmendmentCount,
    permissionPromptCount,
    totalEvents,
    source: 'measured_event_ledger',
  };
}

function invalidateTaskVerifyPass(auditDir, taskId, code, failureKey = 'default-check', extra = {}) {
  if (!auditDir || !taskId) return;
  try {
    mkdirSync(auditDir, { recursive: true });
    const nowIso = new Date().toISOString();
    const latestStatusPath = join(auditDir, `verify-latest-${taskId}.json`);
    atomicWriteJson(latestStatusPath, {
      ok: false,
      taskId,
      code,
      failureKey,
      at: nowIso,
      ...extra,
    });
    const passPath = join(auditDir, `verify-pass-${taskId}.json`);
    if (existsSync(passPath)) {
      let oldPass = {};
      try {
        oldPass = JSON.parse(readFileSync(passPath, 'utf8'));
      } catch {}
      atomicWriteJson(passPath, {
        ...oldPass,
        ok: false,
        deliveryQualified: false,
        validForCurrentContract: false,
        invalidatedByLaterFailure: true,
        invalidatedCode: code,
        invalidatedFailureKey: failureKey,
        invalidatedAt: nowIso,
      });
    }
    const delivPath = join(auditDir, `delivery-qualified-${taskId}.json`);
    if (existsSync(delivPath)) {
      let oldDeliv = {};
      try {
        oldDeliv = JSON.parse(readFileSync(delivPath, 'utf8'));
      } catch {}
      atomicWriteJson(delivPath, {
        ...oldDeliv,
        ok: false,
        invalidatedByLaterFailure: true,
        invalidatedCode: code,
        invalidatedAt: nowIso,
      });
    }
  } catch {}
}

function resolveStudioAuditDir(root, readOnly, auditDirOverride = '') {
  if (auditDirOverride && String(auditDirOverride).trim()) {
    const custom = resolve(auditDirOverride);
    if (readOnly) {
      const rel = relative(root, custom);
      if (!rel || (!rel.startsWith('..') && !isAbsolute(rel))) {
        return join(tmpdir(), 'mengren-studio-ro-audit', sha256Text(root).slice(0, 16));
      }
    }
    return custom;
  }
  if (readOnly) {
    return join(tmpdir(), 'mengren-studio-ro-audit', sha256Text(root).slice(0, 16));
  }
  return join(root, '.audit');
}

function realpathSafe(p) {
  try {
    return realpathSync.native ? realpathSync.native(p) : realpathSync(p);
  } catch {
    return resolve(p);
  }
}

function normalizePathForScan(s) {
  return String(s ?? '').replace(/\\\\/g, '/').replace(/\\/g, '/').toLowerCase();
}

function buildRootMatchPatterns(root) {
  const candidates = new Set();
  for (const raw of [resolve(root), realpathSafe(root)]) {
    const slash = normalizePathForScan(raw).replace(/\/+$/, '');
    if (slash) {
      candidates.add(slash);
      candidates.add(`file:///${slash.replace(/^\/+/, '')}`);
    }
  }
  return [...candidates];
}

function isSandboxedNodeRuntime(verifyCmd) {
  const cmdStr = String(verifyCmd ?? '').trim();
  if (!cmdStr) return false;
  try {
    if (resolve(cmdStr).toLowerCase() === resolve(process.execPath).toLowerCase()) return true;
  } catch {}
  const base = basename(cmdStr).toLowerCase();
  return base === 'node' || base === 'node.exe';
}

let cachedNodePermissionSupport = null;
function supportsNodePermissionFlag() {
  if (cachedNodePermissionSupport !== null) return cachedNodePermissionSupport;
  const probe = spawnSync(
    process.execPath,
    ['--permission', '--allow-fs-read=*', '-e', 'process.exit(0)'],
    { encoding: 'utf8', windowsHide: true },
  );
  cachedNodePermissionSupport = probe.status === 0;
  return cachedNodePermissionSupport;
}

function assessReadOnlyCommandSafety(root, verifyCmd, verifyArgs, projectFileRelList = []) {
  const rootPatterns = buildRootMatchPatterns(root);
  const parts = [verifyCmd, ...(Array.isArray(verifyArgs) ? verifyArgs : [])].map((x) => String(x ?? ''));
  const detectedRefs = [];
  const matchesRootRef = (text) => {
    const norm = normalizePathForScan(text);
    return rootPatterns.some((pat) => pat && norm.includes(pat));
  };

  for (const part of parts) {
    if (matchesRootRef(part)) {
      detectedRefs.push('ABSOLUTE_ORIGINAL_PROJECT_PATH');
    }
    if (/(?:writefile|appendfile|rmsync|unlinksync|renamesync|truncate|copyfile|set-content|out-file|add-content|remove-item|move-item|clear-content)/i.test(part)) {
      const hasAbsPath = /(?:[a-z]:[\\/]|\\\\[^\\]|\/(?:tmp|var|etc|home|users|opt)\/)/i.test(part);
      if (hasAbsPath) detectedRefs.push('ABSOLUTE_PATH_WRITE_OPERATION');
    }
  }

  const policy = loadTrustedProjectExclusions(root);
  const rootReal = realpathSafe(root);
  for (const rel of projectFileRelList) {
    const entryCheck = inspectSafeProjectEntry(root, rootReal, rel, policy);
    if (!entryCheck.allowed || !entryCheck.lst?.isFile()) continue;
    try {
      if (entryCheck.lst.size > 2 * 1024 * 1024) continue;
      const content = readFileSync(entryCheck.abs, 'utf8');
      if (matchesRootRef(content)) {
        detectedRefs.push(`PROJECT_FILE_REFERENCES_ORIGINAL_PATH:${rel}`);
      }
    } catch {}
  }

  if (!isSandboxedNodeRuntime(verifyCmd) || !supportsNodePermissionFlag()) {
    detectedRefs.push('EXTERNAL_OR_UNSANDBOXED_RUNTIME_CANNOT_LOCK_WRITES');
  }

  if (detectedRefs.length > 0) {
    return {
      safeToExecInCopy: false,
      detectedRefs: [...new Set(detectedRefs)],
      reason: '只读模式下检测到项目配置/参数引用了原项目路径或运行环境无法建立内核级只读沙箱，为确保原件零触碰已仅执行只读静态检查并标记验证未执行',
    };
  }
  return { safeToExecInCopy: true, detectedRefs: [] };
}

function readLeaseAndGen(coordDir, resource) {
  const safeRes = String(resource || '').replace(/[^a-zA-Z0-9._-]/g, '_');
  if (!safeRes) throw new Error('INVALID_RESOURCE');
  const locksRoot = join(resolve(coordDir), 'locks');
  const lockDir = join(locksRoot, `${safeRes}.lock`);
  const leasePath = join(lockDir, 'lease.json');
  const genPath = join(resolve(coordDir), 'generations.json');
  let cur = null;
  if (existsSync(leasePath)) {
    try { cur = JSON.parse(readFileSync(leasePath, 'utf8')); } catch {}
  }
  let gens = {};
  if (existsSync(genPath)) {
    try { gens = JSON.parse(readFileSync(genPath, 'utf8')) || {}; } catch {}
  }
  return { safeRes, locksRoot, lockDir, leasePath, genPath, cur, gens };
}

export function acquireStudioLease({ coordDir, resource, owner, ttlMs = 120_000, now = Date.now() }) {
  if (!coordDir || !resource || !owner) throw new Error('LEASE_ARGS_REQUIRED');
  const { safeRes, locksRoot, lockDir, leasePath, genPath } = readLeaseAndGen(coordDir, resource);
  mkdirSync(locksRoot, { recursive: true });

  const tryMkdir = () => {
    try { mkdirSync(lockDir); return true; }
    catch (e) { if (e && e.code === 'EEXIST') return false; throw e; }
  };

  let takeoverReason = 'fresh_acquire';
  if (!tryMkdir()) {
    let cur = null;
    try { cur = JSON.parse(readFileSync(leasePath, 'utf8')); } catch {}
    const isReleased = cur && cur.status === 'handover_released';
    const isExpired = cur && Number.isFinite(cur.expiresAt) && now > cur.expiresAt;
    if (!cur || (!isReleased && !isExpired)) {
      return { acquired: false, reason: 'RESOURCE_BUSY', holder: cur };
    }
    if (isReleased && cur.releasedForOwner && cur.releasedForOwner !== owner) {
      return { acquired: false, reason: 'HANDOVER_TARGET_MISMATCH', holder: cur };
    }
    takeoverReason = isReleased ? 'graceful_handover' : 'expired_crash_recovery';
    const tomb = `${lockDir}.reclaim.${process.pid}.${randomUUID()}`;
    try {
      renameSync(lockDir, tomb);
      rmSync(tomb, { recursive: true, force: true });
    } catch {
      return { acquired: false, reason: 'CONTENTION_LOST' };
    }
    if (!tryMkdir()) return { acquired: false, reason: 'CONTENTION_LOST' };
  }

  let gens = {};
  if (existsSync(genPath)) {
    try { gens = JSON.parse(readFileSync(genPath, 'utf8')) || {}; } catch {}
  }
  const generation = (Number(gens[safeRes]) || 0) + 1;
  gens[safeRes] = generation;
  atomicWriteJson(genPath, gens);

  const lease = {
    resource: safeRes,
    owner,
    status: 'active',
    token: randomUUID(),
    generation,
    pid: process.pid,
    acquiredAt: now,
    expiresAt: now + ttlMs,
    takeoverReason,
  };
  atomicWriteJson(leasePath, lease);
  return { acquired: true, lease, takeoverReason };
}

export function releaseStudioLease({
  coordDir,
  resource,
  token,
  generation,
  reason = 'handover',
  nextOwner = null,
  now = Date.now(),
}) {
  assertStudioFencing({ coordDir, resource, token, generation, now });
  const { leasePath, cur } = readLeaseAndGen(coordDir, resource);
  const released = {
    ...cur,
    status: 'handover_released',
    releasedAt: now,
    releaseReason: scrubText(reason),
    releasedForOwner: nextOwner ? String(nextOwner) : null,
  };
  atomicWriteJson(leasePath, released);
  return { released: true, lease: released };
}

export function assertStudioFencing({ coordDir, resource, token, generation, now = Date.now() }) {
  if (!coordDir || !resource || !token || !Number.isInteger(generation) || generation < 1) {
    throw new Error('FENCING_CREDENTIALS_REQUIRED');
  }
  const { safeRes, leasePath, gens } = readLeaseAndGen(coordDir, resource);
  if (Number(gens[safeRes]) !== generation) {
    throw new Error(`FENCING_TOKEN_SUPERSEDED: gen=${generation} != latest=${gens[safeRes]}`);
  }
  if (!existsSync(leasePath)) throw new Error('LEASE_MISSING');
  const cur = JSON.parse(readFileSync(leasePath, 'utf8'));
  if (cur.status !== 'active') throw new Error(`LEASE_RELEASED_OR_INACTIVE:${cur.status}`);
  if (cur.token !== token || now > cur.expiresAt) throw new Error('LEASE_INVALID_OR_EXPIRED');
  return true;
}

function normalizeRelForPolicy(raw) {
  return String(raw || '')
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '')
    .replace(/^\/+|\/+$/g, '');
}

function loadTrustedProjectExclusions(projectDir) {
  const root = resolve(projectDir);
  const accepted = [];
  const rejected = [];
  const profilePath = join(root, '.agents', 'studio-project.json');
  if (existsSync(profilePath)) {
    try {
      const lst = lstatSync(profilePath);
      if (!lst.isSymbolicLink() && lst.isFile()) {
        const doc = JSON.parse(readFileSync(profilePath, 'utf8'));
        const rawList = Array.isArray(doc?.excludedSensitivePaths) ? doc.excludedSensitivePaths : [];
        for (const raw of rawList) {
          const norm = normalizeRelForPolicy(raw);
          if (!norm || norm === '.' || isAbsolute(String(raw || '')) || norm.includes('..') || /[*?[\]{}]/.test(norm)) {
            rejected.push({ raw, reason: 'INVALID_OR_WILDCARD_EXCLUSION' });
            continue;
          }
          const segs = norm.split('/').filter(Boolean);
          const firstSeg = segs[0].toLowerCase();
          const lastSeg = segs[segs.length - 1].toLowerCase();
          if (segs.length === 1 && PROTECTED_BUSINESS_ROOTS.has(firstSeg)) {
            rejected.push({ raw, reason: 'PROTECTED_BUSINESS_ROOT_CANNOT_BE_EXCLUDED' });
            continue;
          }
          if (DISALLOWED_EXCLUSION_EXT_RE.test(lastSeg)) {
            rejected.push({ raw, reason: 'SOURCE_OR_REGULAR_FILE_CANNOT_BE_EXCLUDED' });
            continue;
          }
          if (!segs.some((s) => SENSITIVE_EXCLUSION_SEGMENT_RE.test(s))) {
            rejected.push({ raw, reason: 'EXCLUSION_MUST_BE_EXPLICIT_SENSITIVE_DIRECTORY' });
            continue;
          }
          accepted.push(norm.toLowerCase());
        }
      }
    } catch {}
  }
  return {
    accepted: [...new Set(accepted)],
    rejected,
  };
}

function isExcludedRelativePath(relPath, absPath, policy) {
  const rel = normalizeRelForPolicy(relPath);
  const relLower = rel.toLowerCase();
  const absLower = normalizePathForScan(absPath || '');
  if (relLower) {
    const segs = relLower.split('/');
    for (const seg of segs) {
      if (IGNORED_DIRS.has(seg) || BUILT_IN_PRIVATE_DIR_NAMES.has(seg)) {
        return { excluded: true, reason: 'IGNORED_OR_PRIVATE_DIR' };
      }
    }
    for (const re of BUILT_IN_PRIVATE_PATH_RES) {
      if (re.test(relLower)) return { excluded: true, reason: 'BUILT_IN_PRIVATE_PATH' };
    }
    if (policy && Array.isArray(policy.accepted)) {
      for (const prefix of policy.accepted) {
        if (relLower === prefix || relLower.startsWith(`${prefix}/`)) {
          return { excluded: true, reason: 'TRUSTED_PROJECT_SENSITIVE_EXCLUSION' };
        }
      }
    }
  }
  if (absLower) {
    for (const re of BUILT_IN_PRIVATE_PATH_RES) {
      if (re.test(absLower)) return { excluded: true, reason: 'BUILT_IN_PRIVATE_ABS_PATH' };
    }
  }
  return { excluded: false, reason: null };
}

function inspectSafeProjectEntry(root, rootReal, relPath, policy) {
  const inside = resolveInside(root, relPath);
  if (!inside) return { allowed: false, reason: 'OUTSIDE_PROJECT_ROOT', rel: normalizeRelForPolicy(relPath), abs: null, lst: null };
  const lexical = isExcludedRelativePath(inside.rel, inside.abs, policy);
  if (lexical.excluded) {
    return { allowed: false, reason: lexical.reason, rel: inside.rel, abs: inside.abs, lst: null };
  }
  let lst;
  try {
    lst = lstatSync(inside.abs);
  } catch {
    return { allowed: false, reason: 'STAT_FAILED', rel: inside.rel, abs: inside.abs, lst: null };
  }
  if (lst.isSymbolicLink()) {
    return { allowed: false, reason: 'SYMLINK_OR_JUNCTION_BLOCKED', rel: inside.rel, abs: inside.abs, lst };
  }
  const realTarget = realpathSafe(inside.abs);
  const expectedReal = resolve(rootReal, inside.rel);
  const realRelFromRoot = relative(rootReal, realTarget).replace(/\\/g, '/');
  if (!realRelFromRoot || realRelFromRoot.startsWith('..') || isAbsolute(realRelFromRoot)) {
    return { allowed: false, reason: 'REALPATH_ESCAPES_PROJECT_ROOT', rel: inside.rel, abs: inside.abs, lst };
  }
  if (normalizePathForScan(realTarget) !== normalizePathForScan(expectedReal)) {
    return { allowed: false, reason: 'REPARSE_OR_LINK_REDIRECT_BLOCKED', rel: inside.rel, abs: inside.abs, lst };
  }
  const realCheck = isExcludedRelativePath(realRelFromRoot, realTarget, policy);
  if (realCheck.excluded) {
    return { allowed: false, reason: 'REALPATH_TARGETS_EXCLUDED_PRIVATE_PATH', rel: inside.rel, abs: inside.abs, lst };
  }
  return { allowed: true, reason: null, rel: inside.rel, abs: inside.abs, lst };
}

export function evaluatePathExclusionPolicy(projectDir) {
  const root = resolve(projectDir);
  const policy = loadTrustedProjectExclusions(root);
  return {
    rootDir: root,
    builtInPrivatePaths: ['mengren/private', 'private-signing', '.ssh', '.gnupg', 'secrets'],
    acceptedProjectExclusions: policy.accepted,
    rejectedProjectExclusions: policy.rejected,
  };
}

export function collectProjectSourceHashes(projectDir) {
  const root = resolve(projectDir);
  const rootReal = realpathSafe(root);
  const policy = loadTrustedProjectExclusions(root);
  if (isExcludedRelativePath('', rootReal, policy).excluded) return {};
  const hashes = {};
  const walk = (dir) => {
    if (!existsSync(dir)) return;
    const entries = readdirSync(dir).sort();
    for (const entry of entries) {
      const full = join(dir, entry);
      const rel = relative(root, full).replace(/\\/g, '/');
      const check = inspectSafeProjectEntry(root, rootReal, rel, policy);
      if (!check.allowed) continue;
      if (check.lst.isDirectory()) {
        walk(check.abs);
      } else if (check.lst.isFile()) {
        hashes[check.rel] = sha256File(check.abs);
      }
    }
  };
  walk(root);
  return hashes;
}

function captureSmallSourceContents(projectDir, fileHashes) {
  const root = resolve(projectDir);
  const rootReal = realpathSafe(root);
  const policy = loadTrustedProjectExclusions(root);
  const snap = {};
  for (const rel of Object.keys(fileHashes || {})) {
    const check = inspectSafeProjectEntry(root, rootReal, rel, policy);
    if (!check.allowed || !check.lst?.isFile()) continue;
    try {
      if (check.lst.size <= 512 * 1024) {
        snap[check.rel] = readFileSync(check.abs, 'utf8');
      }
    } catch {}
  }
  return snap;
}

function diffHashMaps(beforeMap, afterMap) {
  const before = beforeMap || {};
  const after = afterMap || {};
  const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])].sort();
  const added = [];
  const removed = [];
  const modified = [];
  for (const k of keys) {
    if (!(k in before)) added.push(k);
    else if (!(k in after)) removed.push(k);
    else if (before[k] !== after[k]) modified.push(k);
  }
  return { added, removed, modified, drifted: [...added, ...removed, ...modified] };
}

function isCommentedOutCodeLine(trimmed) {
  if (!trimmed.startsWith('//')) return false;
  const body = trimmed.slice(2).trim();
  return /^(?:const|let|var|function|return|if\s*\(|for\s*\(|while\s*\(|import\s+|export\s+|fn\s+|pub\s+fn\s+|struct\s+|impl\s+)/.test(body);
}

export function checkCommentHygiene(projectDir) {
  const root = resolve(projectDir);
  const issues = [];
  const hashes = collectProjectSourceHashes(root);
  for (const rel of Object.keys(hashes)) {
    if (TIDY_TEMP_FILE_RE.test(rel)) {
      issues.push(`${rel} 存在未清理的临时/备份文件`);
      continue;
    }
    if (!SOURCE_CODE_EXT_RE.test(rel) || TEST_FILE_RE.test(rel)) continue;
    const lines = readFileSync(join(root, rel), 'utf8').split(/\r?\n/);
    let commentedCodeRun = 0;
    lines.forEach((line, idx) => {
      const trimmed = line.trim();
      if (/\/\/\s*[-=]{5,}|\/\*\s*[-=]{5,}/.test(line)) {
        issues.push(`${rel}:${idx + 1} 存在装饰横线杂草注释`);
      }
      if (/\bdebugger\s*;/.test(trimmed)) {
        issues.push(`${rel}:${idx + 1} 存在未清理的 debugger 断点`);
      }
      const suppressRe = new RegExp(`(?:@ts-${'ignore'}|@ts-${'nocheck'}|eslint-${'disable'}(?!-next-line\\s+\\S)|TO${'DO'}\\s*\\(\\s*hack\\s*\\)|FIX${'ME'}\\b)`, 'i');
      if (suppressRe.test(line)) {
        issues.push(`${rel}:${idx + 1} 存在未清理的压制或临时缺陷标记`);
      }
      if (/^\s*\/\/\s*20\d{2}-\d{2}-\d{2}\b/.test(line)) {
        issues.push(`${rel}:${idx + 1} 存在历史日期日记式杂草注释`);
      }
      if (isCommentedOutCodeLine(trimmed)) {
        commentedCodeRun += 1;
        if (commentedCodeRun === 3) {
          issues.push(`${rel}:${idx + 1} 存在连续注释掉的死代码块`);
        }
      } else {
        commentedCodeRun = 0;
      }
    });
  }
  return { ok: issues.length === 0, issues, fileHashes: hashes };
}

function stripAnsiAndDuration(rawName) {
  return String(rawName ?? '')
    .replace(/\x1B\[[0-9;]*[A-Za-z]/g, '')
    .replace(/\s*\([0-9.]+m?s\)\s*$/i, '')
    .trim();
}

function isRustUnitTestSource(absPath) {
  if (!absPath || !/\.rs$/i.test(absPath) || !existsSync(absPath)) return false;
  try {
    return /#\[\s*(?:tokio::)?test\b|#\[\s*cfg\s*\(\s*test\s*\)\s*\]|#\[\s*(?:rstest|test_case)\b/.test(readFileSync(absPath, 'utf8'));
  } catch {
    return false;
  }
}

function stripTomlComments(raw) {
  const lines = String(raw || '').split(/\r?\n/);
  return lines
    .map((line) => {
      let quote = '';
      for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (quote) {
          if (ch === '\\' && quote === '"') {
            i++;
            continue;
          }
          if (ch === quote) quote = '';
          continue;
        }
        if (ch === '"' || ch === '\'') {
          quote = ch;
          continue;
        }
        if (ch === '#') return line.slice(0, i);
      }
      return line;
    })
    .join('\n');
}

function extractTomlSectionBody(cleanToml, sectionName) {
  const esc = sectionName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const headerRe = new RegExp(`^\\s*\\[${esc}\\]\\s*$`, 'm');
  const m = headerRe.exec(cleanToml);
  if (!m) return '';
  const start = m.index + m[0].length;
  const rest = cleanToml.slice(start);
  const nextSec = /^\s*\[[^\]]+\]/m.exec(rest);
  return nextSec ? rest.slice(0, nextSec.index) : rest;
}

function extractTomlStringArray(sectionBody, key) {
  const re = new RegExp(`(?:^|\\n)\\s*${key}\\s*=\\s*\\[([\\s\\S]*?)\\]`, 'm');
  const m = re.exec(sectionBody);
  if (!m) return [];
  const items = [];
  for (const sm of m[1].matchAll(/(?:"((?:\\.|[^"\\])*)"|'([^']*)')/g)) {
    const val = (sm[1] ?? sm[2] ?? '').trim();
    if (val) items.push(val);
  }
  return items;
}

function readCargoPackageName(cargoTomlAbs) {
  if (!existsSync(cargoTomlAbs)) return '';
  try {
    const clean = stripTomlComments(readFileSync(cargoTomlAbs, 'utf8'));
    const pkgBody = extractTomlSectionBody(clean, 'package');
    const m = /(?:^|\n)\s*name\s*=\s*(?:"([^"]+)"|'([^']+)')/.exec(pkgBody);
    return (m?.[1] || m?.[2] || '').trim();
  } catch {
    return '';
  }
}

function expandCargoGlobDirs(baseDirAbs, pattern) {
  const normPat = String(pattern || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
  if (!normPat) return [];
  const segs = normPat.split('/').filter(Boolean);
  let frontier = [baseDirAbs];
  for (const seg of segs) {
    const next = [];
    for (const cur of frontier) {
      if (!existsSync(cur)) continue;
      if (seg === '**') {
        const stack = [cur];
        while (stack.length) {
          const d = stack.pop();
          next.push(d);
          let entries = [];
          try {
            entries = readdirSync(d, { withFileTypes: true });
          } catch {
            continue;
          }
          for (const ent of entries) {
            if (IGNORED_DIRS.has(ent.name)) continue;
            const full = join(d, ent.name);
            let lst;
            try {
              lst = lstatSync(full);
            } catch {
              continue;
            }
            if (lst.isSymbolicLink() || !lst.isDirectory()) continue;
            stack.push(full);
          }
        }
      } else if (seg.includes('*')) {
        const segRe = new RegExp('^' + seg.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*') + '$');
        let entries = [];
        try {
          entries = readdirSync(cur, { withFileTypes: true });
        } catch {
          continue;
        }
        for (const ent of entries) {
          if (IGNORED_DIRS.has(ent.name) || !segRe.test(ent.name)) continue;
          const full = join(cur, ent.name);
          let lst;
          try {
            lst = lstatSync(full);
          } catch {
            continue;
          }
          if (lst.isSymbolicLink() || !lst.isDirectory()) continue;
          next.push(full);
        }
      } else {
        const full = join(cur, seg);
        let lst;
        try {
          lst = lstatSync(full);
        } catch {
          continue;
        }
        if (!lst.isSymbolicLink() && lst.isDirectory()) next.push(full);
      }
    }
    frontier = [...new Set(next)];
  }
  return frontier.sort();
}

export function discoverCargoWorkspaceMembers(root, manifestRel = 'Cargo.toml') {
  const rootAbs = resolve(root);
  const relNorm = String(manifestRel || 'Cargo.toml').replace(/\\/g, '/').replace(/^\.\//, '');
  const inside = resolveInside(rootAbs, relNorm);
  if (!inside || !existsSync(inside.abs)) {
    return { isWorkspace: false, workspaceDirRel: '', rootPackageName: '', members: [] };
  }
  let raw = '';
  try {
    raw = readFileSync(inside.abs, 'utf8');
  } catch {
    return { isWorkspace: false, workspaceDirRel: '', rootPackageName: '', members: [] };
  }
  const clean = stripTomlComments(raw);
  const wsBody = extractTomlSectionBody(clean, 'workspace');
  const wsDirAbs = dirname(inside.abs);
  const wsDirRel = relative(rootAbs, wsDirAbs).replace(/\\/g, '/');
  const rootPackageName = readCargoPackageName(inside.abs);
  if (!wsBody) {
    return { isWorkspace: false, workspaceDirRel: wsDirRel, rootPackageName, members: [] };
  }

  const memberPatterns = extractTomlStringArray(wsBody, 'members');
  const excludePatterns = extractTomlStringArray(wsBody, 'exclude');
  const excludedAbs = new Set();
  for (const pat of excludePatterns) {
    for (const dirAbs of expandCargoGlobDirs(wsDirAbs, pat)) {
      excludedAbs.add(normalizePathForScan(dirAbs));
    }
  }

  const members = [];
  const seen = new Set();
  for (const pat of memberPatterns) {
    for (const dirAbs of expandCargoGlobDirs(wsDirAbs, pat)) {
      const normKey = normalizePathForScan(dirAbs);
      if (excludedAbs.has(normKey) || seen.has(normKey)) continue;
      let isUnderExcluded = false;
      for (const ex of excludedAbs) {
        if (normKey.startsWith(`${ex}/`)) {
          isUnderExcluded = true;
          break;
        }
      }
      if (isUnderExcluded) continue;
      const memberManifest = join(dirAbs, 'Cargo.toml');
      if (!existsSync(memberManifest)) continue;
      const relDir = relative(rootAbs, dirAbs).replace(/\\/g, '/');
      if (relDir.startsWith('..') || isAbsolute(relDir)) continue;
      seen.add(normKey);
      const pkgName = readCargoPackageName(memberManifest) || basename(dirAbs);
      members.push({
        name: pkgName,
        relDir,
        manifestRel: relDir ? `${relDir}/Cargo.toml` : 'Cargo.toml',
      });
    }
  }
  return { isWorkspace: true, workspaceDirRel: wsDirRel, rootPackageName, members };
}

function collectRustTestsInCrateDir(root, crateRelDir) {
  const found = [];
  const crateAbs = crateRelDir ? join(root, crateRelDir) : root;
  const walkRs = (dirAbs, requireMacro) => {
    if (!existsSync(dirAbs)) return;
    let entries = [];
    try {
      entries = readdirSync(dirAbs, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      if (IGNORED_DIRS.has(ent.name)) continue;
      const full = join(dirAbs, ent.name);
      let lst;
      try {
        lst = lstatSync(full);
      } catch {
        continue;
      }
      if (lst.isSymbolicLink()) continue;
      if (lst.isDirectory()) {
        walkRs(full, requireMacro);
      } else if (lst.isFile() && /\.rs$/i.test(ent.name)) {
        if (!requireMacro || isRustUnitTestSource(full)) {
          const rel = relative(root, full).replace(/\\/g, '/');
          if (rel && !rel.startsWith('..')) found.push(rel);
        }
      }
    }
  };
  walkRs(join(crateAbs, 'tests'), false);
  walkRs(join(crateAbs, 'src'), true);
  return found;
}

function isAcceptedRegressionTestFile(root, relPath) {
  const norm = String(relPath || '').replace(/\\/g, '/');
  if (TEST_FILE_RE.test(norm) || STRICT_TEST_ENTRY_RE.test(norm)) return true;
  if (/\.rs$/i.test(norm)) return isRustUnitTestSource(join(root, norm));
  return false;
}

export function extractReferencedTestRelPaths(root, args, cmd = '') {
  const out = [];
  const argArr = Array.isArray(args) ? args : [];
  const hasNodeTestFlag = argArr.some((x) => String(x || '').trim() === '--test' || String(x || '').trim().startsWith('--test='));
  const baseCmd = basename(String(cmd || '')).toLowerCase();
  const isCargoTest = /^cargo(?:\.exe)?$/i.test(baseCmd) && argArr.some((a) => a.trim() === 'test');
  for (const arg of argArr) {
    const s = String(arg || '').trim();
    if (!s || s.startsWith('-')) continue;
    const rawCandidate = isAbsolute(s) ? relative(root, s).replace(/\\/g, '/') : s.replace(/\\/g, '/').replace(/^\.\//, '');
    const candidates = [rawCandidate];
    if (!rawCandidate.startsWith('app/') && !isAbsolute(s)) {
      candidates.push(`app/${rawCandidate}`);
    }
    for (const candidate of candidates) {
      const full = join(root, candidate);
      if (
        !candidate.startsWith('..') &&
        existsSync(full) &&
        statSync(full).isFile() &&
        (TEST_FILE_RE.test(candidate) || STRICT_TEST_ENTRY_RE.test(candidate) || (hasNodeTestFlag && SOURCE_CODE_EXT_RE.test(candidate)))
      ) {
        out.push(candidate);
        break;
      }
    }
  }
  if (isCargoTest && out.length === 0) {
    const policy = loadTrustedProjectExclusions(root);
    const rootReal = realpathSafe(root);
    const packageFilters = [];
    let manifestRel = 'Cargo.toml';
    for (let i = 0; i < argArr.length; i++) {
      const tok = String(argArr[i] || '').trim();
      if (tok === '-p' || tok === '--package') {
        if (argArr[i + 1]) packageFilters.push(String(argArr[++i]).trim());
      } else if (tok.startsWith('--package=')) {
        const v = tok.slice('--package='.length).trim();
        if (v) packageFilters.push(v);
      } else if (tok === '--manifest-path') {
        if (argArr[i + 1]) {
          const rawM = String(argArr[++i]).trim();
          manifestRel = isAbsolute(rawM) ? relative(root, rawM).replace(/\\/g, '/') : rawM.replace(/\\/g, '/').replace(/^\.\//, '');
        }
      } else if (tok.startsWith('--manifest-path=')) {
        const rawM = tok.slice('--manifest-path='.length).trim();
        if (rawM) {
          manifestRel = isAbsolute(rawM) ? relative(root, rawM).replace(/\\/g, '/') : rawM.replace(/\\/g, '/').replace(/^\.\//, '');
        }
      }
    }

    const ws = discoverCargoWorkspaceMembers(root, manifestRel);
    const targetDirs = [];
    if (ws.isWorkspace && ws.members.length > 0) {
      if (packageFilters.length > 0) {
        for (const m of ws.members) {
          if (packageFilters.includes(m.name) || packageFilters.includes(m.relDir)) {
            targetDirs.push(m.relDir);
          }
        }
        if (ws.rootPackageName && packageFilters.includes(ws.rootPackageName)) {
          targetDirs.push(ws.workspaceDirRel);
        }
      } else {
        for (const m of ws.members) targetDirs.push(m.relDir);
        targetDirs.push(ws.workspaceDirRel);
      }
    } else {
      const mDir = dirname(manifestRel);
      targetDirs.push(mDir === '.' ? '' : mDir.replace(/\\/g, '/'));
    }

    const cargoCandidates = [];
    for (const dirRel of [...new Set(targetDirs)]) {
      cargoCandidates.push(...collectRustTestsInCrateDir(root, dirRel));
    }
    for (const rel of cargoCandidates) {
      const check = inspectSafeProjectEntry(root, rootReal, rel, policy);
      if (check.allowed && check.lst?.isFile()) out.push(check.rel);
    }
  }
  return [...new Set(out)];
}

const JS_REGEX_PREFIX_KEYWORDS = new Set([
  'return',
  'case',
  'throw',
  'delete',
  'void',
  'typeof',
  'yield',
  'await',
  'in',
  'instanceof',
  'of',
  'new',
  'else',
  'do',
  'export',
  'default',
]);

const JS_CONTROL_PAREN_KEYWORDS = new Set(['if', 'while', 'for', 'with']);

function isJsAsciiLetter(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isJsAsciiDigit(code) {
  return code >= 48 && code <= 57;
}

function isJsIdentStart(code) {
  return isJsAsciiLetter(code) || code === 95 || code === 36 || code > 127;
}

function isJsIdentPart(code) {
  return isJsIdentStart(code) || isJsAsciiDigit(code);
}

function scanJsLexical(code, stripStringBodies) {
  const s = String(code || '');
  const len = s.length;
  let out = '';
  let startIdx = 0;
  if (len >= 2 && s[0] === '#' && s[1] === '!') {
    while (startIdx < len && s[startIdx] !== '\n') startIdx++;
    if (startIdx < len && s[startIdx] === '\n') {
      out += '\n';
      startIdx++;
    }
  }
  let inTemplateText = false;
  const templateBraceStack = [];
  const parenControlStack = [];
  let canStartRegex = true;
  let afterDot = false;
  let prevControlKeyword = false;

  for (let i = startIdx; i < len; i++) {
    const ch = s[i];
    const next = s[i + 1];

    if (inTemplateText) {
      if (ch === '\\' && i + 1 < len) {
        if (!stripStringBodies) out += ch + next;
        i++;
        continue;
      }
      if (ch === '`') {
        out += ch;
        inTemplateText = false;
        canStartRegex = false;
        afterDot = false;
        prevControlKeyword = false;
        continue;
      }
      if (ch === '$' && next === '{') {
        out += '${';
        templateBraceStack.push(0);
        inTemplateText = false;
        canStartRegex = true;
        afterDot = false;
        prevControlKeyword = false;
        i++;
        continue;
      }
      if (!stripStringBodies) out += ch;
      continue;
    }

    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '\f' || ch === '\v' || ch === '\uFEFF') {
      out += ch;
      continue;
    }

    if (ch === '/' && next === '/') {
      i += 2;
      while (i < len && s[i] !== '\n') i++;
      if (i < len && s[i] === '\n') out += '\n';
      continue;
    }

    if (ch === '/' && next === '*') {
      i += 2;
      while (i < len && !(s[i] === '*' && s[i + 1] === '/')) i++;
      if (i < len) i++;
      out += ' ';
      continue;
    }

    if (ch === "'" || ch === '"') {
      const q = ch;
      out += q;
      i++;
      while (i < len) {
        const c = s[i];
        if (c === '\\' && i + 1 < len) {
          if (!stripStringBodies) out += c + s[i + 1];
          i += 2;
          continue;
        }
        if (c === q) {
          out += q;
          break;
        }
        if (!stripStringBodies) out += c;
        i++;
      }
      canStartRegex = false;
      afterDot = false;
      prevControlKeyword = false;
      continue;
    }

    if (ch === '`') {
      out += ch;
      inTemplateText = true;
      continue;
    }

    if (ch === '/' && canStartRegex) {
      let j = i + 1;
      let inClass = false;
      let closed = false;
      while (j < len) {
        const c = s[j];
        if (c === '\n' || c === '\r') break;
        if (c === '\\') {
          if (j + 1 >= len || s[j + 1] === '\n' || s[j + 1] === '\r') break;
          j += 2;
          continue;
        }
        if (inClass) {
          if (c === ']') inClass = false;
          j++;
          continue;
        }
        if (c === '[') {
          inClass = true;
          j++;
          continue;
        }
        if (c === '/') {
          j++;
          while (j < len && isJsAsciiLetter(s.charCodeAt(j))) j++;
          closed = true;
          break;
        }
        j++;
      }
      if (closed) {
        out += stripStringBodies ? '/(?:)/' : s.slice(i, j);
        i = j - 1;
        canStartRegex = false;
        afterDot = false;
        prevControlKeyword = false;
        continue;
      }
    }

    if (ch === '{') {
      if (templateBraceStack.length > 0) {
        templateBraceStack[templateBraceStack.length - 1]++;
      }
      out += ch;
      canStartRegex = true;
      afterDot = false;
      prevControlKeyword = false;
      continue;
    }

    if (ch === '}') {
      if (templateBraceStack.length > 0) {
        if (templateBraceStack[templateBraceStack.length - 1] === 0) {
          templateBraceStack.pop();
          out += ch;
          inTemplateText = true;
          continue;
        }
        templateBraceStack[templateBraceStack.length - 1]--;
      }
      out += ch;
      canStartRegex = true;
      afterDot = false;
      prevControlKeyword = false;
      continue;
    }

    if (ch === '(') {
      parenControlStack.push(prevControlKeyword);
      out += ch;
      canStartRegex = true;
      afterDot = false;
      prevControlKeyword = false;
      continue;
    }

    if (ch === ')') {
      const isCtrl = parenControlStack.length > 0 ? parenControlStack.pop() : false;
      out += ch;
      canStartRegex = isCtrl;
      afterDot = false;
      prevControlKeyword = false;
      continue;
    }

    if (ch === '.' && next === '.' && s[i + 2] === '.') {
      out += '...';
      i += 2;
      canStartRegex = true;
      afterDot = false;
      prevControlKeyword = false;
      continue;
    }

    if (ch === '?' && next === '.' && !isJsAsciiDigit(s.charCodeAt(i + 2))) {
      out += '?.';
      i++;
      canStartRegex = false;
      afterDot = true;
      prevControlKeyword = false;
      continue;
    }

    if (ch === '.') {
      out += ch;
      canStartRegex = false;
      afterDot = true;
      prevControlKeyword = false;
      continue;
    }

    if ((ch === '+' && next === '+') || (ch === '-' && next === '-')) {
      out += ch + next;
      i++;
      afterDot = false;
      prevControlKeyword = false;
      continue;
    }

    const codePoint = s.charCodeAt(i);
    if (isJsIdentStart(codePoint)) {
      let j = i + 1;
      while (j < len && isJsIdentPart(s.charCodeAt(j))) j++;
      const word = s.slice(i, j);
      out += word;
      i = j - 1;
      canStartRegex = !afterDot && JS_REGEX_PREFIX_KEYWORDS.has(word);
      prevControlKeyword = !afterDot && (JS_CONTROL_PAREN_KEYWORDS.has(word) || (prevControlKeyword && word === 'await'));
      afterDot = false;
      continue;
    }

    if (isJsAsciiDigit(codePoint)) {
      let j = i + 1;
      while (j < len && isJsIdentPart(s.charCodeAt(j))) j++;
      out += s.slice(i, j);
      i = j - 1;
      canStartRegex = false;
      afterDot = false;
      prevControlKeyword = false;
      continue;
    }

    out += ch;
    canStartRegex = ch !== ']';
    afterDot = false;
    prevControlKeyword = false;
  }

  return out;
}

function stripJsCommentsAndStringBodies(code) {
  return scanJsLexical(code, true);
}

export function loadAllowedIgnoredTestRules(root) {
  const cfgPath = join(resolve(root), '.agents', 'studio-project.json');
  if (!existsSync(cfgPath)) return [];
  let doc;
  try {
    doc = JSON.parse(readFileSync(cfgPath, 'utf8'));
  } catch {
    return [];
  }
  const rawList = Array.isArray(doc?.allowedIgnoredTests) ? doc.allowedIgnoredTests : [];
  const rules = [];
  for (const entry of rawList) {
    let pattern = '';
    let reason = '';
    let match = 'exact';
    if (typeof entry === 'string') {
      pattern = entry.trim();
    } else if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
      pattern = typeof entry.pattern === 'string' ? entry.pattern.trim() : '';
      reason = typeof entry.reason === 'string' ? entry.reason.trim() : '';
      if (entry.match !== undefined) {
        const m = String(entry.match).trim().toLowerCase();
        if (m !== 'exact' && m !== 'suffix' && m !== 'prefix') continue;
        match = m;
      }
    } else {
      continue;
    }
    if (!pattern || pattern.length < 4 || pattern.includes('*')) continue;
    rules.push({ pattern, reason, match });
  }
  return rules;
}

export function matchesAllowedIgnoredTest(caseName, rules, { isStaticFnName = false } = {}) {
  const name = String(caseName || '').trim();
  if (!name || !Array.isArray(rules) || rules.length === 0) return false;
  const leaf = name.includes('::') ? name.slice(name.lastIndexOf('::') + 2) : name;
  for (const r of rules) {
    if (!r || typeof r.pattern !== 'string' || r.pattern.length < 4 || r.pattern.includes('*')) continue;
    const pat = r.pattern;
    const patLeaf = pat.includes('::') ? pat.slice(pat.lastIndexOf('::') + 2) : pat;
    const mode = r.match || 'exact';
    if (mode === 'exact') {
      if (name === pat || name.endsWith(`::${pat}`)) return true;
      if (isStaticFnName && pat.includes('::') && patLeaf === name) return true;
    } else if (mode === 'suffix') {
      if (name.endsWith(pat) || leaf.endsWith(pat)) return true;
      if (isStaticFnName && pat.includes('::') && name.endsWith(patLeaf)) return true;
    } else if (mode === 'prefix') {
      if (name.startsWith(pat) || leaf.startsWith(pat)) return true;
      if (isStaticFnName && pat.includes('::') && name.startsWith(patLeaf)) return true;
    }
  }
  return false;
}

export function scanTestFileSourceMarkers(absPath) {
  if (!absPath || !existsSync(absPath)) {
    return { hasSkipOrTodoMarker: false, declaredCases: [], ignoredCases: [], unattributedIgnoreCount: 0 };
  }
  const content = readFileSync(absPath, 'utf8');
  const lower = absPath.toLowerCase();
  if (lower.endsWith('.py')) {
    const nonComment = content
      .split(/\r?\n/)
      .filter((l) => !/^\s*#/.test(l))
      .join('\n');
    const hasSkipOrTodoMarker =
      /@\s*(?:unittest\s*\.\s*skip(?:If|Unless)?|pytest\s*\.\s*mark\s*\.\s*(?:skip(?:if)?|xfail))\b/.test(nonComment) ||
      /\bself\s*\.\s*skipTest\s*\(/.test(nonComment) ||
      /\bpytest\s*\.\s*(?:skip|xfail)\s*\(/.test(nonComment);
    const declaredCases = [];
    for (const m of nonComment.matchAll(/^\s*(?:async\s+)?def\s+(test_[A-Za-z0-9_]+)\s*\(/gm)) {
      declaredCases.push(m[1]);
    }
    return { hasSkipOrTodoMarker, declaredCases: [...new Set(declaredCases)], ignoredCases: [], unattributedIgnoreCount: 0 };
  }
  if (lower.endsWith('.rs')) {
    const nonComment = content
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .split(/\r?\n/)
      .filter((l) => !/^\s*\/\//.test(l))
      .join('\n');
    const ignoredCases = [];
    let unattributedIgnoreCount = 0;
    const ignoreRe = /#\[\s*ignore(?:\s*\]|\s*(?:=|\()[^\]]*\])/g;
    for (const im of nonComment.matchAll(ignoreRe)) {
      const after = nonComment.slice(im.index + im[0].length);
      const fnM = /^\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(after);
      if (fnM && fnM[1]) {
        ignoredCases.push(fnM[1]);
      } else {
        unattributedIgnoreCount++;
      }
    }
    const hasSkipOrTodoMarker = ignoredCases.length > 0 || unattributedIgnoreCount > 0;
    const declaredCases = [];
    for (const m of nonComment.matchAll(/#\[\s*(?:(?:tokio::)?test|rstest|test_case)\b[^\]]*\]\s*(?:(?:#\[[^\]]*\]\s*)*)(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/gm)) {
      declaredCases.push(m[1]);
    }
    return {
      hasSkipOrTodoMarker,
      declaredCases: [...new Set(declaredCases)],
      ignoredCases: [...new Set(ignoredCases)],
      unattributedIgnoreCount,
    };
  }
  if (lower.endsWith('.dart')) {
    const nonComment = content
      .split(/\r?\n/)
      .filter((l) => !/^\s*\/\//.test(l))
      .join('\n');
    const hasSkipOrTodoMarker = /\bskip\s*:\s*(?!false\b)(?:true|['"`])/i.test(nonComment);
    const declaredCases = [];
    for (const m of nonComment.matchAll(/\b(?:test|testWidgets)\s*\(\s*(['"`])((?:\\.|(?!\1).)+)\1/g)) {
      if (m[2]?.trim()) declaredCases.push(m[2].trim());
    }
    return { hasSkipOrTodoMarker, declaredCases: [...new Set(declaredCases)], ignoredCases: [], unattributedIgnoreCount: 0 };
  }
  const codeWithoutStrings = stripJsCommentsAndStringBodies(content);
  const hasSkipOrTodoMarker =
    /\b(?:test|it|describe)\s*\.\s*(?:skip|todo)\s*\(/.test(codeWithoutStrings) ||
    /\{\s*(?:skip|todo)\s*:\s*(?:true|['"`])/i.test(codeWithoutStrings);
  const declaredCases = [];
  const codeWithoutComments = stripCommentsPreserveStrings(content);
  const declRe = /\b(?:test|it)\s*(?:\.\s*(?:skip|todo|only))?\s*\(\s*(['"`])((?:\\.|(?!\1).)+)\1/g;
  for (const m of codeWithoutComments.matchAll(declRe)) {
    const title = String(m[2] || '').trim();
    if (title) declaredCases.push(title);
  }
  return { hasSkipOrTodoMarker, declaredCases: [...new Set(declaredCases)], ignoredCases: [], unattributedIgnoreCount: 0 };
}

function detectCommandSemantics(cmd, argList) {
  const baseCmd = basename(String(cmd || '')).toLowerCase();
  const isNode = /^node(?:\.exe)?$/i.test(baseCmd);
  const isPython = /^(?:python(?:\d+(?:\.\d+)?)?|py)(?:\.exe)?$/i.test(baseCmd);
  const isCargo = /^cargo(?:\.exe)?$/i.test(baseCmd);
  const isFlutterOrDart = /^(?:flutter|dart)(?:\.exe|\.bat|\.cmd)?$/i.test(baseCmd);
  const isShell = /^(?:powershell|pwsh|cmd|bash|sh)(?:\.exe)?$/i.test(baseCmd);
  const joinedArgs = argList.join(' ');
  const mIdx = argList.findIndex((a) => a.trim() === '-m');
  const pyModule = mIdx >= 0 && argList[mIdx + 1] ? argList[mIdx + 1].trim().toLowerCase() : '';

  const isReadOnlyTextCmd =
    /^(?:cat|type|head|tail|more|less|grep|rg|findstr|get-content|select-string)(?:\.exe)?$/i.test(baseCmd) ||
    (isShell &&
      /\b(?:get-content|select-string|readfilesync|test-path|type|cat|head|tail|findstr)\b/i.test(joinedArgs) &&
      !/\b(?:pytest|unittest|cargo\s+test|flutter(?:\.ps1|\.bat)?\s+test|dart\s+test|--test)\b/i.test(joinedArgs));

  const isSyntaxFlag =
    argList.some((a) => SYNTAX_ONLY_FLAG_RE.test(a.trim())) ||
    (isNode && argList.some((a) => a.trim() === '-c')) ||
    (isPython && /^(?:py_compile|compileall|ast)$/.test(pyModule)) ||
    (/^tsc(?:\.cmd|\.exe)?$/i.test(baseCmd) && argList.some((a) => a.trim() === '--noEmit')) ||
    (isCargo && argList.some((a) => /^(?:check|clippy|metadata)$/i.test(a.trim())) && !argList.some((a) => a.trim() === 'test')) ||
    ((isFlutterOrDart || /flutter\.ps1/i.test(joinedArgs)) && argList.some((a) => a.trim() === 'analyze') && !argList.some((a) => a.trim() === 'test'));

  const isSyntaxOnly = Boolean(isSyntaxFlag || isReadOnlyTextCmd);

  let runnerKind = 'none';
  if (!isSyntaxOnly) {
    if (isCargo && argList.some((a) => a.trim() === 'test')) {
      runnerKind = 'cargo';
    } else if (
      (isFlutterOrDart && argList.some((a) => a.trim() === 'test')) ||
      (/flutter(?:\.ps1|\.bat|\.cmd)?/i.test(joinedArgs) && argList.some((a) => a.trim() === 'test')) ||
      argList.some((a) => /_test\.dart$/i.test(a.replace(/\\/g, '/')))
    ) {
      runnerKind = 'flutter';
    } else if (/^pytest(?:\.exe|\.cmd)?$/i.test(baseCmd) || (isPython && (pyModule === 'pytest' || argList.some((a) => /(?:^|[\\/])pytest(?:\.py)?$/i.test(a))))) {
      runnerKind = 'pytest';
    } else if (isPython && pyModule === 'unittest') {
      runnerKind = 'unittest';
    } else if (
      argList.some((a) => a === '--test' || a.startsWith('--test=') || a === 'test' || /^test:[a-z0-9:_-]+$/i.test(a)) ||
      /\b(?:npm|pnpm|yarn)(?:\.cmd)?\s+(?:run\s+)?test(?::[a-z0-9:_-]+)?\b/i.test(joinedArgs) ||
      /^(?:vitest|jest)(?:\.exe|\.cmd)?$/i.test(baseCmd) ||
      argList.some((a) => STRICT_TEST_ENTRY_RE.test(a.replace(/\\/g, '/')))
    ) {
      runnerKind = 'node';
    }
  }
  return {
    baseCmd,
    isSyntaxOnly,
    isReadOnlyTextInspection: isReadOnlyTextCmd,
    runnerKind,
    isTestRunner: runnerKind !== 'none',
  };
}

function parseCargoOutput(lines, cleanText) {
  const passedCases = [];
  const failedCases = [];
  const skippedCases = [];
  for (const rawLine of lines) {
    const line = rawLine.trim();
    const okM = /^test\s+(.+?)\s+\.\.\.\s+ok\b/.exec(line);
    if (okM) {
      passedCases.push(okM[1].trim());
      continue;
    }
    const failM = /^test\s+(.+?)\s+\.\.\.\s+FAILED\b/.exec(line);
    if (failM) {
      failedCases.push(failM[1].trim());
      continue;
    }
    const ignM = /^test\s+(.+?)\s+\.\.\.\s+ignored\b/.exec(line);
    if (ignM) {
      skippedCases.push(ignM[1].trim());
    }
  }
  let discoveredTotal = 0;
  for (const m of cleanText.matchAll(/^running\s+(\d+)\s+tests?\b/gim)) {
    discoveredTotal += Number.parseInt(m[1], 10) || 0;
  }
  let hasSummary = false;
  let passedTotal = 0;
  let failedTotal = 0;
  let ignoredTotal = 0;
  for (const m of cleanText.matchAll(
    /^test result:\s*(?:ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;\s+(\d+)\s+measured;\s+(\d+)\s+filtered out/gim,
  )) {
    hasSummary = true;
    passedTotal += Number.parseInt(m[1], 10) || 0;
    failedTotal += Number.parseInt(m[2], 10) || 0;
    ignoredTotal += Number.parseInt(m[3], 10) || 0;
  }
  const realPassedCount = hasSummary ? passedTotal : passedCases.length;
  const failCount = Math.max(failedTotal, failedCases.length);
  const skipCount = Math.max(ignoredTotal, skippedCases.length);
  const discoveredCount = Math.max(discoveredTotal, realPassedCount + failCount + skipCount);
  return {
    discoveredCount,
    realPassedCount,
    failCount,
    skipCount,
    todoCount: 0,
    cancelledCount: 0,
    passedCases,
    failedCases,
    skippedCases,
    todoCases: [],
  };
}

function parseFlutterOutput(lines) {
  const passedCases = [];
  const failedCases = [];
  const skippedCases = [];
  const testsById = new Map();
  let jsonEventCount = 0;
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) continue;
    try {
      const ev = JSON.parse(trimmed);
      if (!ev || typeof ev !== 'object' || !ev.type) continue;
      jsonEventCount++;
      if (ev.type === 'testStart' && ev.test && typeof ev.test.id === 'number') {
        const name = String(ev.test.name || '').trim();
        if (name && !/^loading\s+/i.test(name) && !/^\((?:setUpAll|tearDownAll)\)$/i.test(name)) {
          testsById.set(ev.test.id, name);
        }
      } else if (ev.type === 'testDone' && typeof ev.testID === 'number') {
        if (ev.hidden) continue;
        const name = testsById.get(ev.testID);
        if (!name) continue;
        if (ev.skipped) skippedCases.push(name);
        else if (ev.result === 'success') passedCases.push(name);
        else failedCases.push(name);
      }
    } catch {}
  }
  if (jsonEventCount > 0) {
    const realPassedCount = passedCases.length;
    const failCount = failedCases.length;
    const skipCount = skippedCases.length;
    return {
      discoveredCount: realPassedCount + failCount + skipCount,
      realPassedCount,
      failCount,
      skipCount,
      todoCount: 0,
      cancelledCount: 0,
      passedCases,
      failedCases,
      skippedCases,
      todoCases: [],
    };
  }

  let prevPass = 0;
  let prevSkip = 0;
  let prevFail = 0;
  let maxPass = 0;
  let maxSkip = 0;
  let maxFail = 0;
  let activeName = '';
  const isMetaTitle = (msg) =>
    !msg ||
    /^(?:loading|compiling)\s+/i.test(msg) ||
    /^\((?:setUpAll|tearDownAll)\)$/i.test(msg) ||
    /^(?:All tests passed!|Some tests failed\.|No tests ran\.?)$/i.test(msg);

  for (const rawLine of lines) {
    const line = rawLine.trim();
    const m = /^\d{2}:\d{2}\s+\+(\d+)(?:\s+~(\d+))?(?:\s+-(\d+))?:\s*(.*)$/.exec(line);
    if (!m) continue;
    const p = Number.parseInt(m[1], 10) || 0;
    const s = m[2] ? Number.parseInt(m[2], 10) || 0 : 0;
    const f = m[3] ? Number.parseInt(m[3], 10) || 0 : 0;
    const msg = String(m[4] || '').trim();
    const isErrLine = /\[E\]\s*$/.test(msg);
    const isSkipLine = /\(skipped\)\s*$/i.test(msg);
    const cleanMsg = msg.replace(/\s*(?:\[E\]|\(skipped\))\s*$/i, '').trim();

    if (p > prevPass && activeName) {
      passedCases.push(activeName);
      activeName = '';
    }
    if (s > prevSkip || isSkipLine) {
      const target = isSkipLine && !isMetaTitle(cleanMsg) ? cleanMsg : activeName;
      if (target) skippedCases.push(target);
      if (target === activeName) activeName = '';
    }
    if (f > prevFail || isErrLine) {
      const target = isErrLine && !isMetaTitle(cleanMsg) ? cleanMsg : activeName;
      if (target) failedCases.push(target);
      if (target === activeName) activeName = '';
    }

    prevPass = p;
    prevSkip = s;
    prevFail = f;
    if (p > maxPass) maxPass = p;
    if (s > maxSkip) maxSkip = s;
    if (f > maxFail) maxFail = f;

    if (!isErrLine && !isSkipLine && !isMetaTitle(cleanMsg)) {
      activeName = cleanMsg;
    }
  }
  const realPassedCount = Math.max(maxPass, passedCases.length);
  const skipCount = Math.max(maxSkip, skippedCases.length);
  const failCount = Math.max(maxFail, failedCases.length);
  return {
    discoveredCount: realPassedCount + skipCount + failCount,
    realPassedCount,
    failCount,
    skipCount,
    todoCount: 0,
    cancelledCount: 0,
    passedCases,
    failedCases,
    skippedCases,
    todoCases: [],
  };
}

function parsePytestOutput(lines, cleanText) {
  const passedCases = [];
  const failedCases = [];
  const skippedCases = [];
  const todoCases = [];

  for (const rawLine of lines) {
    const line = rawLine.trim();
    const m1 = /^([^\s]+::[^\s]+)\s+(PASSED|FAILED|SKIPPED|XFAIL|XPASS|ERROR)\b/.exec(line);
    if (m1) {
      const name = m1[1].trim();
      const st = m1[2];
      if (st === 'PASSED' || st === 'XPASS') passedCases.push(name);
      else if (st === 'FAILED' || st === 'ERROR') failedCases.push(name);
      else if (st === 'SKIPPED') skippedCases.push(name);
      else if (st === 'XFAIL') todoCases.push(name);
      continue;
    }
    const m2 = /^(PASSED|FAILED|SKIPPED|XFAIL|XPASS|ERROR)\s+([^\s]+::[^\s]+)(?:\s+-.*)?$/.exec(line);
    if (m2) {
      const st = m2[1];
      const name = m2[2].trim();
      if (st === 'PASSED' || st === 'XPASS') passedCases.push(name);
      else if (st === 'FAILED' || st === 'ERROR') failedCases.push(name);
      else if (st === 'SKIPPED') skippedCases.push(name);
      else if (st === 'XFAIL') todoCases.push(name);
    }
  }

  let summaryLine = '';
  for (let i = lines.length - 1; i >= 0; i--) {
    const l = lines[i].trim();
    if (/\bin\s+\d+(?:\.\d+)?s\b/i.test(l) && /\b(?:passed|failed|skipped|errors?|xfailed|xpassed|no tests ran)\b/i.test(l)) {
      summaryLine = l;
      break;
    }
  }
  const getCount = (re) => {
    const m = re.exec(summaryLine);
    return m ? Number.parseInt(m[1], 10) : null;
  };
  const noTestsRan = /\bno tests ran\b/i.test(summaryLine) || /\bcollected\s+0\s+items\b/i.test(cleanText);
  const sumPass = getCount(/\b(\d+)\s+passed\b/i);
  const sumFail = getCount(/\b(\d+)\s+failed\b/i);
  const sumErr = getCount(/\b(\d+)\s+errors?\b/i);
  const sumSkip = getCount(/\b(\d+)\s+skipped\b/i);
  const sumXfail = getCount(/\b(\d+)\s+xfailed\b/i);
  const collectedM = /\bcollected\s+(\d+)\s+items?\b/i.exec(cleanText);
  const collected = collectedM ? Number.parseInt(collectedM[1], 10) : 0;

  const realPassedCount = noTestsRan ? 0 : (sumPass !== null ? sumPass : passedCases.length);
  const failCount = Math.max((sumFail ?? 0) + (sumErr ?? 0), failedCases.length);
  const skipCount = Math.max(sumSkip ?? 0, skippedCases.length);
  const todoCount = Math.max(sumXfail ?? 0, todoCases.length);
  const discoveredCount = Math.max(collected, realPassedCount + failCount + skipCount + todoCount);

  return {
    discoveredCount,
    realPassedCount,
    failCount,
    skipCount,
    todoCount,
    cancelledCount: 0,
    passedCases,
    failedCases,
    skippedCases,
    todoCases,
  };
}

function parseUnittestOutput(lines, cleanText) {
  const passedCases = [];
  const failedCases = [];
  const skippedCases = [];
  const todoCases = [];

  let pendingCaseId = '';
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    const vM = /^([A-Za-z0-9_.-]+(?:\s+\([^)]+\))?)\s+\.\.\.\s+(ok|FAIL|ERROR|skipped\b.*|expected failure|unexpected success)\s*$/i.exec(line);
    if (vM) {
      const name = vM[1].trim();
      const st = vM[2].toLowerCase();
      if (st === 'ok') passedCases.push(name);
      else if (st === 'fail' || st === 'error' || st === 'unexpected success') failedCases.push(name);
      else if (st.startsWith('skipped')) skippedCases.push(name);
      else if (st === 'expected failure') todoCases.push(name);
      pendingCaseId = '';
      continue;
    }
    const headOnlyM = /^([A-Za-z0-9_.-]+\s+\([A-Za-z0-9_.]+\))$/.exec(line);
    if (headOnlyM) {
      pendingCaseId = headOnlyM[1].trim();
      continue;
    }
    if (pendingCaseId) {
      const docStatusM = /\.\.\.\s+(ok|FAIL|ERROR|skipped\b.*|expected failure|unexpected success)\s*$/i.exec(line);
      if (docStatusM) {
        const st = docStatusM[1].toLowerCase();
        if (st === 'ok') passedCases.push(pendingCaseId);
        else if (st === 'fail' || st === 'error' || st === 'unexpected success') failedCases.push(pendingCaseId);
        else if (st.startsWith('skipped')) skippedCases.push(pendingCaseId);
        else if (st === 'expected failure') todoCases.push(pendingCaseId);
        pendingCaseId = '';
        continue;
      }
      pendingCaseId = '';
    }
    const tbM = /^(?:FAIL|ERROR):\s+([A-Za-z0-9_.-]+(?:\s+\([^)]+\))?)\s*$/.exec(line);
    if (tbM) {
      failedCases.push(tbM[1].trim());
    }
  }

  let ranCount = 0;
  for (const m of cleanText.matchAll(/^Ran\s+(\d+)\s+tests?\s+in\s+[\d.]+s/gim)) {
    ranCount = Number.parseInt(m[1], 10) || 0;
  }
  const noTests = /^NO TESTS RAN\b/im.test(cleanText);
  const okM = /^OK(?:\s*\(([^)]+)\))?\s*$/im.exec(cleanText);
  const failM = /^FAILED\s*\(([^)]+)\)\s*$/im.exec(cleanText);

  const extractDetail = (detailStr, key) => {
    if (!detailStr) return 0;
    const m = new RegExp(`\\b${key}\\s*=\\s*(\\d+)`, 'i').exec(detailStr);
    return m ? Number.parseInt(m[1], 10) : 0;
  };

  let skipCount = skippedCases.length;
  let todoCount = todoCases.length;
  let failCount = failedCases.length;
  let realPassedCount = passedCases.length;

  if (noTests || ranCount === 0) {
    realPassedCount = 0;
  } else if (okM) {
    const d = okM[1] || '';
    const s = extractDetail(d, 'skipped');
    const xf = extractDetail(d, 'expected failures');
    skipCount = Math.max(skipCount, s);
    todoCount = Math.max(todoCount, xf);
    realPassedCount = Math.max(0, ranCount - skipCount - todoCount);
  } else if (failM) {
    const d = failM[1] || '';
    const f = extractDetail(d, 'failures');
    const e = extractDetail(d, 'errors');
    const u = extractDetail(d, 'unexpected successes');
    const s = extractDetail(d, 'skipped');
    const xf = extractDetail(d, 'expected failures');
    failCount = Math.max(failCount, f + e + u);
    skipCount = Math.max(skipCount, s);
    todoCount = Math.max(todoCount, xf);
    realPassedCount = Math.max(0, ranCount - failCount - skipCount - todoCount);
  }

  return {
    discoveredCount: ranCount,
    realPassedCount,
    failCount,
    skipCount,
    todoCount,
    cancelledCount: 0,
    passedCases,
    failedCases,
    skippedCases,
    todoCases,
  };
}

export function parseTestRunnerOutput({ cmd, args = [], stdout = '', stderr = '', exitCode = 0 }) {
  const argList = (Array.isArray(args) ? args : []).map((a) => String(a ?? ''));
  const cleanText = `${stdout || ''}\n${stderr || ''}`.replace(/\x1B\[[0-9;]*[A-Za-z]/g, '');
  const lines = cleanText.split(/\r?\n/);

  const sem = detectCommandSemantics(cmd, argList);
  let { runnerKind, isTestRunner } = sem;
  if (!sem.isSyntaxOnly && runnerKind === 'none') {
    if (/^\d{2}:\d{2}\s+\+\d+(?:\s+~\d+)?(?:\s+-\d+)?:\s*/m.test(cleanText)) {
      runnerKind = 'flutter';
      isTestRunner = true;
    } else if (/^test result:\s*(?:ok|FAILED)\.\s+\d+\s+passed;/im.test(cleanText)) {
      runnerKind = 'cargo';
      isTestRunner = true;
    } else if (/^(?:#|ℹ)\s+tests\s+\d+\b/im.test(cleanText) && /^(?:#|ℹ)\s+pass\s+\d+\b/im.test(cleanText)) {
      runnerKind = 'node';
      isTestRunner = true;
    }
  }

  if (runnerKind === 'cargo') {
    const r = parseCargoOutput(lines, cleanText);
    return {
      isSyntaxOnly: sem.isSyntaxOnly,
      isReadOnlyTextInspection: sem.isReadOnlyTextInspection,
      runnerKind,
      isTestRunner,
      exitCode,
      ...r,
      passedCases: [...new Set(r.passedCases)],
      failedCases: [...new Set(r.failedCases)],
      skippedCases: [...new Set(r.skippedCases)],
      todoCases: [...new Set(r.todoCases)],
    };
  }
  if (runnerKind === 'flutter') {
    const r = parseFlutterOutput(lines);
    return {
      isSyntaxOnly: sem.isSyntaxOnly,
      isReadOnlyTextInspection: sem.isReadOnlyTextInspection,
      runnerKind,
      isTestRunner,
      exitCode,
      ...r,
      passedCases: [...new Set(r.passedCases)],
      failedCases: [...new Set(r.failedCases)],
      skippedCases: [...new Set(r.skippedCases)],
      todoCases: [...new Set(r.todoCases)],
    };
  }
  if (runnerKind === 'pytest') {
    const r = parsePytestOutput(lines, cleanText);
    return {
      isSyntaxOnly: sem.isSyntaxOnly,
      isReadOnlyTextInspection: sem.isReadOnlyTextInspection,
      runnerKind,
      isTestRunner,
      exitCode,
      ...r,
      passedCases: [...new Set(r.passedCases)],
      failedCases: [...new Set(r.failedCases)],
      skippedCases: [...new Set(r.skippedCases)],
      todoCases: [...new Set(r.todoCases)],
    };
  }
  if (runnerKind === 'unittest') {
    const r = parseUnittestOutput(lines, cleanText);
    return {
      isSyntaxOnly: sem.isSyntaxOnly,
      isReadOnlyTextInspection: sem.isReadOnlyTextInspection,
      runnerKind,
      isTestRunner,
      exitCode,
      ...r,
      passedCases: [...new Set(r.passedCases)],
      failedCases: [...new Set(r.failedCases)],
      skippedCases: [...new Set(r.skippedCases)],
      todoCases: [...new Set(r.todoCases)],
    };
  }

  const passedCases = [];
  const failedCases = [];
  const skippedCases = [];
  const todoCases = [];

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    if (/#\s*SKIP\b/i.test(line)) {
      const name = stripAnsiAndDuration(
        line
          .replace(/^(?:ok|not ok)\s+\d+\s*-\s*/i, '')
          .replace(/^[﹣\-•*ℹ✔✖✓×]\s*/u, '')
          .replace(/#\s*SKIP.*$/i, ''),
      );
      if (name) skippedCases.push(name);
      continue;
    }
    if (/#\s*TODO\b/i.test(line)) {
      const name = stripAnsiAndDuration(
        line
          .replace(/^(?:ok|not ok)\s+\d+\s*-\s*/i, '')
          .replace(/^[﹣\-•*ℹ✔✖✓×]\s*/u, '')
          .replace(/#\s*TODO.*$/i, ''),
      );
      if (name) todoCases.push(name);
      continue;
    }

    const tapOk = /^ok\s+\d+\s*-\s*(.+)$/i.exec(line);
    if (tapOk) {
      const name = stripAnsiAndDuration(tapOk[1]);
      if (name && !STRICT_TEST_ENTRY_RE.test(name.replace(/\\/g, '/'))) passedCases.push(name);
      continue;
    }
    const tapNotOk = /^not ok\s+\d+\s*-\s*(.+)$/i.exec(line);
    if (tapNotOk) {
      const name = stripAnsiAndDuration(tapNotOk[1]);
      if (name && !STRICT_TEST_ENTRY_RE.test(name.replace(/\\/g, '/'))) failedCases.push(name);
      continue;
    }
    const specPass = /^[✔✓]\s+(.+)$/u.exec(line);
    if (specPass) {
      const name = stripAnsiAndDuration(specPass[1]);
      if (name && !STRICT_TEST_ENTRY_RE.test(name.replace(/\\/g, '/'))) passedCases.push(name);
      continue;
    }
    const specFail = /^[✖×]\s+(.+)$/u.exec(line);
    if (specFail) {
      const name = stripAnsiAndDuration(specFail[1]);
      if (
        name &&
        !/^failing tests:?$/i.test(name) &&
        !STRICT_TEST_ENTRY_RE.test(name.replace(/\\/g, '/'))
      ) {
        failedCases.push(name);
      }
    }
  }

  const matchLastCount = (re) => {
    let val = null;
    for (const m of cleanText.matchAll(re)) {
      val = Number.parseInt(m[1], 10);
    }
    return Number.isFinite(val) ? val : null;
  };

  const discoveredCount = matchLastCount(/(?:^|\s|#|ℹ)\s*tests\s+(\d+)\b/gim) ?? 0;
  const summaryPass = matchLastCount(/(?:^|\s|#|ℹ)\s*pass(?:ed)?\s+(\d+)\b/gim);
  const summaryFail = matchLastCount(/(?:^|\s|#|ℹ)\s*fail(?:ed)?\s+(\d+)\b/gim);
  const summarySkip = matchLastCount(/(?:^|\s|#|ℹ)\s*skip(?:ped)?\s+(\d+)\b/gim);
  const summaryTodo = matchLastCount(/(?:^|\s|#|ℹ)\s*todo\s+(\d+)\b/gim);
  const summaryCancelled = matchLastCount(/(?:^|\s|#|ℹ)\s*cancelled\s+(\d+)\b/gim);

  const realPassedCount = summaryPass !== null ? summaryPass : passedCases.length;
  const skipCount = Math.max(summarySkip ?? 0, skippedCases.length);
  const todoCount = Math.max(summaryTodo ?? 0, todoCases.length);
  const failCount = Math.max(summaryFail ?? 0, failedCases.length);
  const cancelledCount = summaryCancelled ?? 0;

  return {
    isSyntaxOnly: sem.isSyntaxOnly,
    isReadOnlyTextInspection: sem.isReadOnlyTextInspection,
    runnerKind,
    isTestRunner,
    exitCode,
    discoveredCount,
    realPassedCount,
    failCount,
    skipCount,
    todoCount,
    cancelledCount,
    passedCases: [...new Set(passedCases)],
    failedCases: [...new Set(failedCases)],
    skippedCases: [...new Set(skippedCases)],
    todoCases: [...new Set(todoCases)],
  };
}

function copyProjectToIsolatedSandbox(srcRoot, dstRoot) {
  const root = resolve(srcRoot);
  const rootReal = realpathSafe(root);
  const policy = loadTrustedProjectExclusions(root);
  if (isExcludedRelativePath('', rootReal, policy).excluded) return;
  const walkCopy = (curSrc, curDst) => {
    mkdirSync(curDst, { recursive: true });
    for (const entry of readdirSync(curSrc).sort()) {
      const fullSrc = join(curSrc, entry);
      const rel = relative(root, fullSrc).replace(/\\/g, '/');
      const check = inspectSafeProjectEntry(root, rootReal, rel, policy);
      if (!check.allowed) continue;
      const fullDst = join(curDst, entry);
      if (check.lst.isDirectory()) walkCopy(check.abs, fullDst);
      else if (check.lst.isFile()) copyFileSync(check.abs, fullDst);
    }
  };
  walkCopy(root, dstRoot);
}

function cleanMeaningful(s) {
  return String(s ?? '').replace(/[\s\p{P}\p{S}]+/gu, '');
}

function validatePremiseReset(premiseResetNote, premiseEvidenceRelPath, root, taskId, failureKey, breakerEntry) {
  const note = String(premiseResetNote ?? '').trim();
  const meaningfulChars = cleanMeaningful(note);
  if (meaningfulChars.length < 12) {
    return { ok: false, reason: '前提验证记录不得为空白或敷衍短语，须写明被证伪的隐含前提与实测依据（至少 12 个有效字）' };
  }
  if (/^(?:ok|retry|fixed|done|pass|test|continue|再试一次|重试|继续|已修)+$/i.test(meaningfulChars)) {
    return { ok: false, reason: '前提验证记录仅含空泛重试口号，未记录实际前提核实结论' };
  }
  if (/(?:没有核实|未核实|没核实|没做过|未做过|未验证|没验证|没有验证|没有测试|没测过|未测试|跳过前提|随便填|敷衍|继续沿用|沿用当前方案|沿用原方案|再运行一遍|再跑一遍|重新跑一遍|再试一遍|看看这次|碰运气|nothing\s+checked|not\s+verified|no\s+test|skipped\s+premise|same\s+approach|rerun\s+again)/i.test(note)) {
    return { ok: false, reason: '前提验证记录自述未核实前提或沿用原方案重跑，拒绝解除两败熔断' };
  }
  if (!premiseEvidenceRelPath || !String(premiseEvidenceRelPath).trim()) {
    return { ok: false, reason: '解除两败熔断必须提供同任务、同故障的结构化前提实测证据 JSON (premiseEvidenceRelPath)' };
  }
  const resolved = resolveInside(root, premiseEvidenceRelPath);
  if (!resolved || !existsSync(resolved.abs)) {
    return { ok: false, reason: `前提验证证据文件不存在或越界: ${premiseEvidenceRelPath}` };
  }
  if (!resolved.rel.toLowerCase().endsWith('.json')) {
    return { ok: false, reason: `前提验证证据必须为结构化实测 JSON（拒绝无关文档 ${resolved.rel}）` };
  }
  const rawEv = readFileSync(resolved.abs, 'utf8').trim();
  if (rawEv.length < 16) {
    return { ok: false, reason: `前提验证证据文件内容过短或为空: ${premiseEvidenceRelPath}` };
  }
  let parsed;
  try {
    parsed = JSON.parse(rawEv);
  } catch {
    return { ok: false, reason: `前提验证 JSON 证据无法解析: ${premiseEvidenceRelPath}` };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, reason: '前提验证 JSON 证据格式无效' };
  }
  if (!parsed.taskId || String(parsed.taskId).trim() !== String(taskId || '').trim()) {
    return { ok: false, reason: `前提验证证据必须强绑定当前任务 taskId (${taskId})，实际: ${parsed.taskId ?? '缺失'}` };
  }
  if (!parsed.failureKey || String(parsed.failureKey).trim() !== String(failureKey || '').trim()) {
    return { ok: false, reason: `前提验证证据必须强绑定当前故障项 failureKey (${failureKey})，实际: ${parsed.failureKey ?? '缺失'}` };
  }
  const lastFailMs = breakerEntry?.lastFailedAt ? Date.parse(breakerEntry.lastFailedAt) : 0;
  const evTimeRaw = parsed.recordedAt ?? parsed.observedAt ?? parsed.testedAt;
  const evTimeMs = typeof evTimeRaw === 'number' ? evTimeRaw : typeof evTimeRaw === 'string' ? Date.parse(evTimeRaw) : Number.NaN;
  if (!Number.isFinite(evTimeMs)) {
    return { ok: false, reason: '前提验证证据缺少有效实验时间戳 (recordedAt / observedAt)' };
  }
  if (Number.isFinite(lastFailMs) && lastFailMs > 0 && evTimeMs < lastFailMs - 1000) {
    return { ok: false, reason: `前提验证实验时间早于最近一次失败时间 (${evTimeRaw} < ${breakerEntry.lastFailedAt})，请基于失败后新实验提交` };
  }
  const premiseText = String(parsed.premise ?? parsed.hypothesis ?? '').trim();
  const experimentText = String(parsed.experiment ?? parsed.command ?? '').trim();
  const observationText = String(parsed.observation ?? parsed.result ?? '').trim();
  const conclusionText = String(parsed.conclusion ?? '').trim();
  if (cleanMeaningful(premiseText).length < 6) {
    return { ok: false, reason: '前提验证 JSON 证据缺少有效 premise/hypothesis 假设说明' };
  }
  if (cleanMeaningful(experimentText).length < 6) {
    return { ok: false, reason: '前提验证 JSON 证据缺少有效 experiment/command 实测命令或实验步骤' };
  }
  if (cleanMeaningful(observationText).length < 6) {
    return { ok: false, reason: '前提验证 JSON 证据缺少有效 observation/result 实测观测结果' };
  }
  if (cleanMeaningful(conclusionText).length < 6) {
    return { ok: false, reason: '前提验证 JSON 证据缺少有效 conclusion 结论与方案修正说明' };
  }
  if (/(?:继续沿用|沿用当前方案|再运行一遍|未核实|没有测试)/i.test(conclusionText)) {
    return { ok: false, reason: '前提验证证据结论自述沿用原方案或未实测，拒绝解除熔断' };
  }
  const evSha = sha256File(resolved.abs);
  const usedList = Array.isArray(breakerEntry?.usedEvidenceHashes) ? breakerEntry.usedEvidenceHashes : [];
  if (evSha && usedList.includes(evSha)) {
    return { ok: false, reason: '该前提实验证据已在先前熔断中使用过，请提交针对本次失败的新实验证据' };
  }
  return {
    ok: true,
    note: scrubText(note),
    evidenceRelPath: resolved.rel,
    evidenceSha256: evSha,
  };
}

function buildBreakerScopeKey(root, taskId, failureKey) {
  const projHash = sha256Text(normalizePathForScan(realpathSafe(root))).slice(0, 16);
  return `${projHash}::${String(taskId || '').trim()}::${String(failureKey || 'default-check').trim()}`;
}

function resolveDefaultRegressionRunner(root, relPath) {
  const norm = String(relPath || '').replace(/\\/g, '/');
  if (norm.endsWith('.py')) {
    const winVenv = join(root, '.venv', 'Scripts', 'python.exe');
    const posixVenv = join(root, '.venv', 'bin', 'python');
    const pyCmd = existsSync(winVenv) ? winVenv : existsSync(posixVenv) ? posixVenv : 'python';
    if (existsSync(join(root, 'pytest.ini')) || existsSync(join(root, 'tests', 'conftest.py'))) {
      return { cmd: pyCmd, args: ['-B', '-m', 'pytest', '-p', 'no:cacheprovider', '-v', norm] };
    }
    return { cmd: pyCmd, args: ['-B', '-m', 'unittest', '-v', norm] };
  }
  if (norm.endsWith('.rs')) {
    const args = ['test', '--offline'];
    const m = /^tests\/([^/]+)\.rs$/i.exec(norm);
    if (m) args.push('--test', m[1]);
    return { cmd: 'cargo', args };
  }
  if (norm.endsWith('_test.dart')) {
    const flPs1 = join(root, 'scripts', 'flutter.ps1');
    if (existsSync(flPs1)) {
      const argRel = norm.replace(/^app\//i, '');
      return { cmd: 'powershell.exe', args: ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', '.\\scripts\\flutter.ps1', 'test', argRel] };
    }
    return { cmd: 'flutter', args: ['test', norm] };
  }
  return {
    cmd: process.execPath,
    args: norm.endsWith('.ts')
      ? ['--experimental-strip-types', '--test', '--test-reporter=tap', norm]
      : ['--test', '--test-reporter=tap', norm],
  };
}

function collectMandatoryRegressionEntries(root, auditDir, projectFilesMap) {
  const map = new Map();
  const issues = [];
  const addEntry = (relPath, requiredCases = [], source = 'repo', verifyCmd = undefined, verifyArgs = undefined) => {
    const resolved = resolveInside(root, String(relPath || ''));
    if (!resolved) {
      issues.push({ source, code: 'REGRESSION_ENTRY_PATH_OUTSIDE_PROJECT', relPath: String(relPath || '') });
      return;
    }
    if (!existsSync(resolved.abs)) {
      issues.push({ source, code: 'REGRESSION_TEST_FILE_MISSING', relPath: resolved.rel });
      return;
    }
    const prev = map.get(resolved.rel);
    const mergedCases = [...new Set([...(prev?.requiredCases || []), ...(Array.isArray(requiredCases) ? requiredCases : [])])];
    map.set(resolved.rel, {
      relPath: resolved.rel,
      requiredCases: mergedCases,
      source: prev?.source || source,
      verifyCmd: verifyCmd || prev?.verifyCmd || undefined,
      verifyArgs: Array.isArray(verifyArgs) && verifyArgs.length ? verifyArgs : prev?.verifyArgs || undefined,
    });
  };

  const repoManifestPath = join(root, 'tests', 'regression-manifest.json');
  if (existsSync(repoManifestPath)) {
    try {
      const doc = JSON.parse(readFileSync(repoManifestPath, 'utf8'));
      const items = Array.isArray(doc?.regressions)
        ? doc.regressions
        : Array.isArray(doc)
          ? doc
          : null;
      if (!items) {
        issues.push({ source: 'repo_manifest', code: 'REGRESSION_MANIFEST_SCHEMA_INVALID', path: 'tests/regression-manifest.json' });
      } else {
        for (const it of items) {
          if (!it || typeof it !== 'object' || Array.isArray(it)) {
            issues.push({ source: 'repo_manifest', code: 'REGRESSION_ENTRY_MALFORMED', path: 'tests/regression-manifest.json' });
            continue;
          }
          if (it.active !== false) {
            const rel = String(it.regressionTestRelPath || '').trim();
            if (!rel) {
              issues.push({ source: 'repo_manifest', code: 'REGRESSION_ENTRY_PATH_MISSING', defectId: it.defectId || null });
              continue;
            }
            addEntry(rel, it.requiredCases || [], 'repo_manifest', it.verifyCmd, it.verifyArgs);
          }
        }
      }
    } catch {
      issues.push({ source: 'repo_manifest', code: 'REGRESSION_MANIFEST_CORRUPT_JSON', path: 'tests/regression-manifest.json' });
    }
  }

  const indexPath = join(auditDir, 'lessons-regression-index.json');
  if (existsSync(indexPath)) {
    try {
      const lessons = JSON.parse(readFileSync(indexPath, 'utf8'));
      if (!Array.isArray(lessons)) {
        issues.push({ source: 'lessons_index', code: 'LESSONS_INDEX_SCHEMA_INVALID', path: '.audit/lessons-regression-index.json' });
      } else {
        for (const l of lessons) {
          if (!l || typeof l !== 'object') {
            issues.push({ source: 'lessons_index', code: 'LESSONS_ENTRY_MALFORMED' });
            continue;
          }
          if (l.active !== false) {
            const rel = String(l.regressionTestRelPath || '').trim();
            if (!rel) {
              issues.push({ source: 'lessons_index', code: 'LESSONS_ENTRY_PATH_MISSING', defectId: l.defectId || null });
              continue;
            }
            const lessonCmd = l.regressionVerifyCmd || (Array.isArray(l.regressionExecution?.command) ? l.regressionExecution.command[0] : undefined);
            const lessonArgs = Array.isArray(l.regressionVerifyArgs) && l.regressionVerifyArgs.length
              ? l.regressionVerifyArgs
              : Array.isArray(l.regressionExecution?.command) && l.regressionExecution.command.length > 1
                ? l.regressionExecution.command.slice(1)
                : undefined;
            addEntry(rel, l.requiredCases || [], 'lessons_index', lessonCmd, lessonArgs);
          }
        }
      }
    } catch {
      issues.push({ source: 'lessons_index', code: 'LESSONS_INDEX_CORRUPT_JSON', path: '.audit/lessons-regression-index.json' });
    }
  }

  for (const rel of Object.keys(projectFilesMap || {})) {
    if (STRICT_TEST_ENTRY_RE.test(rel) && existsSync(join(root, rel))) {
      addEntry(rel, [], 'repo_test_suite');
    }
  }

  return { ok: issues.length === 0, issues, entries: [...map.values()] };
}

function parseCanonicalTestIdentity(rawCase) {
  const s = String(rawCase || '').trim();
  if (!s) return { exact: '', cls: '', method: '' };
  const utM = /^([A-Za-z0-9_]+)\s+\(([^)]+)\)$/.exec(s);
  if (utM) {
    const parts = utM[2].split('.').filter(Boolean);
    const method = utM[1];
    const cls = parts.length >= 2 && parts[parts.length - 1] === method ? parts[parts.length - 2] : parts[parts.length - 1] || '';
    return { exact: s, cls, method };
  }
  if (s.includes('::')) {
    const parts = s.split('::').filter(Boolean);
    const method = parts[parts.length - 1] || '';
    const cls = parts.length >= 3 ? parts[parts.length - 2] : '';
    return { exact: s, cls, method };
  }
  return { exact: s, cls: '', method: s };
}

function hasMatchedCaseIdentity(requiredCase, passedCases) {
  const list = Array.isArray(passedCases) ? passedCases : [...(passedCases || [])];
  if (list.includes(requiredCase)) return true;
  const req = parseCanonicalTestIdentity(requiredCase);
  if (!req.method) return false;
  return list.some((cand) => {
    const c = parseCanonicalTestIdentity(cand);
    if (c.exact === req.exact) return true;
    if (c.method !== req.method) return false;
    if (req.cls && c.cls) return req.cls === c.cls;
    return !req.cls || !c.cls;
  });
}

function evaluateSkipAndIgnorePolicy({ root, staticScans, parsedRun }) {
  const allowedRules = loadAllowedIgnoredTestRules(root);
  const allowedIgnoredCases = [];
  const unexpectedStaticIgnores = [];
  let unattributedIgnoreCount = 0;
  let hasNonRustStaticSkip = false;

  for (const s of staticScans || []) {
    const isRs = /\.rs$/i.test(String(s.rel || ''));
    if (isRs) {
      unattributedIgnoreCount += Number(s.unattributedIgnoreCount || 0);
      for (const fnName of s.ignoredCases || []) {
        if (matchesAllowedIgnoredTest(fnName, allowedRules, { isStaticFnName: true })) {
          allowedIgnoredCases.push(fnName);
        } else {
          unexpectedStaticIgnores.push(`${s.rel}::${fnName}`);
        }
      }
    } else if (s.hasSkipOrTodoMarker) {
      hasNonRustStaticSkip = true;
    }
  }

  const runtimeSkippedCases = Array.isArray(parsedRun?.skippedCases) ? parsedRun.skippedCases : [];
  const runtimeSkipCount = Number(parsedRun?.skipCount || 0);
  const hiddenRuntimeSkipCount = Math.max(0, runtimeSkipCount - runtimeSkippedCases.length);
  const unexpectedRuntimeSkips = [];
  for (const name of runtimeSkippedCases) {
    if (parsedRun?.runnerKind === 'cargo' && matchesAllowedIgnoredTest(name, allowedRules, { isStaticFnName: false })) {
      allowedIgnoredCases.push(name);
    } else {
      unexpectedRuntimeSkips.push(name);
    }
  }
  const unexpectedSkipCount = unexpectedRuntimeSkips.length + hiddenRuntimeSkipCount;
  const blocked =
    hasNonRustStaticSkip ||
    unexpectedStaticIgnores.length > 0 ||
    unattributedIgnoreCount > 0 ||
    unexpectedSkipCount > 0 ||
    Number(parsedRun?.todoCount || 0) > 0;

  return {
    blocked,
    hasNonRustStaticSkip,
    allowedIgnoredCases: [...new Set(allowedIgnoredCases)],
    unexpectedStaticIgnores,
    unattributedIgnoreCount,
    unexpectedRuntimeSkips,
    hiddenRuntimeSkipCount,
    unexpectedSkipCount,
  };
}

function runSingleNodeTestSuite(root, relPath, requiredCases = [], verifyCmd = undefined, verifyArgs = undefined) {
  const abs = join(root, relPath);
  const staticScan = scanTestFileSourceMarkers(abs);
  const cleanEnv = { ...process.env };
  delete cleanEnv.NODE_TEST_CONTEXT;
  const resolved = verifyCmd && Array.isArray(verifyArgs) && verifyArgs.length
    ? { cmd: verifyCmd, args: verifyArgs }
    : resolveDefaultRegressionRunner(root, relPath);
  const run = spawnCommandCrossPlatform(resolved.cmd, resolved.args, {
    cwd: root,
    env: cleanEnv,
    encoding: 'utf8',
    windowsHide: true,
  });
  const parsed = parseTestRunnerOutput({
    cmd: resolved.cmd,
    args: resolved.args,
    stdout: run.stdout,
    stderr: run.stderr,
    exitCode: run.status ?? 1,
  });
  const skipEval = evaluateSkipAndIgnorePolicy({
    root,
    staticScans: [{ rel: relPath, ...staticScan }],
    parsedRun: parsed,
  });
  const missingCases = (requiredCases || []).filter((c) => !hasMatchedCaseIdentity(c, parsed.passedCases));
  const ok =
    run.status === 0 &&
    !run.error &&
    !parsed.isSyntaxOnly &&
    !skipEval.blocked &&
    parsed.failCount === 0 &&
    parsed.realPassedCount >= 1 &&
    missingCases.length === 0;
  return {
    ok,
    relPath,
    exitCode: run.status ?? 1,
    staticSkipOrTodo: skipEval.hasNonRustStaticSkip || skipEval.unexpectedStaticIgnores.length > 0 || skipEval.unattributedIgnoreCount > 0,
    parsed: {
      ...parsed,
      allowedIgnoredCases: skipEval.allowedIgnoredCases,
      unexpectedSkipCount: skipEval.unexpectedSkipCount,
    },
    missingCases,
  };
}

export function freezeAndVerifyCandidate({
  projectDir,
  taskId,
  verifyCmd,
  verifyArgs = [],
  failureKey = 'default-check',
  premiseResetNote = '',
  premiseEvidenceRelPath = '',
  readOnly = false,
  allowPartialDebug = false,
  auditDir: auditDirOverride = '',
}) {
  if (!projectDir || !taskId || !verifyCmd) throw new Error('FREEZE_VERIFY_ARGS_REQUIRED');
  const root = resolve(projectDir);
  const existingContractInfo = findExistingContract(root, taskId);
  const effectiveReadOnly = Boolean(readOnly || existingContractInfo?.contract?.readOnly);
  const auditDir = resolveStudioAuditDir(root, effectiveReadOnly, auditDirOverride);
  mkdirSync(auditDir, { recursive: true });

  const failVerify = (payload) => {
    invalidateTaskVerifyPass(auditDir, taskId, payload.code, failureKey, { stage: payload.stage });
    return payload;
  };

  if (!allowPartialDebug) {
    const cliSkipHit = detectCliSkipFilter(formatCommandTokensForClassify(verifyCmd, verifyArgs));
    if (cliSkipHit) {
      return failVerify({
        ok: false,
        stage: 'verify_preflight',
        code: 'VERIFY_CLI_SKIP_FILTER_REJECTED',
        command: [verifyCmd, ...verifyArgs],
        matchedFilter: cliSkipHit.matched,
        reason: `验证命令包含跳测过滤参数 (${cliSkipHit.matched})，严禁在正式冻结验证中跳过用例`,
      });
    }
  }

  const hygiene = checkCommentHygiene(root);
  if (!hygiene.ok && !effectiveReadOnly) {
    const isWeedOnly = hygiene.issues.every((x) => x.includes('装饰横线'));
    return failVerify({
      ok: false,
      stage: 'tidy_before_freeze',
      code: isWeedOnly ? 'COMMENT_WEEDS_FOUND' : 'TIDY_BEFORE_FREEZE_FAILED',
      issues: hygiene.issues,
    });
  }

  const breakerPath = join(auditDir, 'circuit-breaker.json');
  const breaker = existsSync(breakerPath) ? JSON.parse(readFileSync(breakerPath, 'utf8')) : {};
  const breakerScopeKey = buildBreakerScopeKey(root, taskId, failureKey);
  const curBreakerEntry = breaker[breakerScopeKey];
  const curStrikes = Number(curBreakerEntry?.strikes || 0);
  if (curStrikes >= 2) {
    if (!premiseResetNote) {
      return failVerify({
        ok: false,
        stage: 'circuit_breaker',
        code: 'TWO_STRIKE_PREMISE_CHECK_REQUIRED',
        strikes: curStrikes,
        reason: `当前项目任务 (${taskId}) 的故障项 (${failureKey}) 已连续失败 ${curStrikes} 次，已触发熔断！必须先验证隐含前提并提供同项目、同任务、同故障的新实验 JSON 证据方可继续。`,
      });
    }
    const checkPremise = validatePremiseReset(premiseResetNote, premiseEvidenceRelPath, root, taskId, failureKey, curBreakerEntry);
    if (!checkPremise.ok) {
      return failVerify({
        ok: false,
        stage: 'circuit_breaker',
        code: 'INVALID_PREMISE_RESET_NOTE',
        strikes: curStrikes,
        reason: checkPremise.reason,
      });
    }
    const premisePath = join(auditDir, `premise-check-${taskId}-${failureKey.replace(/[^a-zA-Z0-9._-]/g, '_')}.json`);
    atomicWriteJson(premisePath, {
      projectScope: breakerScopeKey.split('::')[0],
      taskId,
      failureKey,
      previousStrikes: curStrikes,
      premiseVerifiedNote: checkPremise.note,
      premiseEvidenceRelPath: checkPremise.evidenceRelPath,
      premiseEvidenceSha256: checkPremise.evidenceSha256,
      recordedAt: new Date().toISOString(),
    });
    const prevUsed = Array.isArray(curBreakerEntry?.usedEvidenceHashes) ? curBreakerEntry.usedEvidenceHashes : [];
    breaker[breakerScopeKey] = {
      strikes: 0,
      taskId,
      failureKey,
      premiseVerifiedNote: checkPremise.note,
      premiseRecordPath: effectiveReadOnly ? premisePath : relative(root, premisePath).replace(/\\/g, '/'),
      premiseEvidenceSha256: checkPremise.evidenceSha256,
      usedEvidenceHashes: [...new Set([...prevUsed, checkPremise.evidenceSha256].filter(Boolean))],
      resetAt: new Date().toISOString(),
    };
    atomicWriteJson(breakerPath, breaker);
  }

  const frozenFiles = hygiene.fileHashes;
  const manifestSha256 = sha256Text(JSON.stringify(frozenFiles));
  const frozenRecord = {
    schema: 3,
    taskId,
    readOnly: effectiveReadOnly,
    auditDir,
    frozenAt: new Date().toISOString(),
    fileCount: Object.keys(frozenFiles).length,
    manifestSha256,
    files: frozenFiles,
  };
  const frozenPath = join(auditDir, 'frozen-candidate.json');
  atomicWriteJson(frozenPath, frozenRecord);

  if (effectiveReadOnly) {
    const safety = assessReadOnlyCommandSafety(root, verifyCmd, verifyArgs, Object.keys(frozenFiles));
    if (!safety.safeToExecInCopy) {
      const unexecPath = join(auditDir, `verify-unexecuted-${taskId}.json`);
      atomicWriteJson(unexecPath, {
        ok: false,
        taskId,
        readOnly: true,
        executed: false,
        verificationStatus: 'UNEXECUTED',
        code: 'READ_ONLY_UNEXECUTED_CANNOT_GUARANTEE_ORIGINAL_IMMUTABLE',
        staticHygieneOk: hygiene.ok,
        staticHygieneIssues: hygiene.issues,
        detectedRefs: safety.detectedRefs,
        reason: safety.reason,
        manifestSha256,
        originalPreserved: true,
        recordedAt: new Date().toISOString(),
      });
      return failVerify({
        ok: false,
        stage: 'read_only_preflight',
        code: 'READ_ONLY_UNEXECUTED_CANNOT_GUARANTEE_ORIGINAL_IMMUTABLE',
        verificationStatus: 'UNEXECUTED',
        executed: false,
        staticHygieneOk: hygiene.ok,
        originalPreserved: true,
        auditDir,
        reportPath: unexecPath,
        detectedRefs: safety.detectedRefs,
        reason: safety.reason,
      });
    }
  }

  const cleanEnv = { ...process.env };
  delete cleanEnv.NODE_TEST_CONTEXT;
  let execCwd = root;
  let execCmd = verifyCmd;
  let execArgs = verifyArgs;
  let roSandboxDir = null;
  let sandboxBeforeHashes = null;
  if (effectiveReadOnly) {
    roSandboxDir = mkdtempSync(join(tmpdir(), 'studio-ro-sandbox-'));
    copyProjectToIsolatedSandbox(root, roSandboxDir);
    sandboxBeforeHashes = collectProjectSourceHashes(roSandboxDir);
    const realSandbox = realpathSafe(roSandboxDir);
    execCwd = realSandbox;
    execCmd = process.execPath;
    execArgs = [
      '--permission',
      '--allow-fs-read=*',
      `--allow-fs-write=${realSandbox}`,
      ...verifyArgs,
    ];
  }

  let res;
  let sandboxDiff = null;
  try {
    res = spawnCommandCrossPlatform(execCmd, execArgs, {
      cwd: execCwd,
      env: cleanEnv,
      encoding: 'utf8',
      windowsHide: true,
    });
    if (effectiveReadOnly && roSandboxDir) {
      const sandboxAfterHashes = collectProjectSourceHashes(roSandboxDir);
      sandboxDiff = diffHashMaps(sandboxBeforeHashes, sandboxAfterHashes);
    }
  } finally {
    if (roSandboxDir) {
      try { rmSync(roSandboxDir, { recursive: true, force: true }); } catch {}
    }
  }

  const postHashes = collectProjectSourceHashes(root);
  const rootDiff = diffHashMaps(frozenRecord.files, postHashes);

  if (effectiveReadOnly) {
    const combinedErr = `${res?.stdout || ''}\n${res?.stderr || ''}`;
    if ((sandboxDiff && sandboxDiff.drifted.length > 0) || /ERR_ACCESS_DENIED|FileSystemWrite/i.test(combinedErr)) {
      return failVerify({
        ok: false,
        stage: 'read_only_violation',
        code: 'READ_ONLY_MUTATION_BLOCKED',
        attemptedMutations: sandboxDiff ? sandboxDiff.drifted : [],
        added: sandboxDiff ? sandboxDiff.added : [],
        removed: sandboxDiff ? sandboxDiff.removed : [],
        modified: sandboxDiff ? sandboxDiff.modified : [],
        originalPreserved: rootDiff.drifted.length === 0,
      });
    }
  }

  const referencedTestRels = extractReferencedTestRelPaths(root, verifyArgs, verifyCmd);
  const staticScans = referencedTestRels.map((rel) => ({ rel, ...scanTestFileSourceMarkers(join(root, rel)) }));
  const parsedRun = parseTestRunnerOutput({
    cmd: verifyCmd,
    args: verifyArgs,
    stdout: res?.stdout || '',
    stderr: res?.stderr || '',
    exitCode: res?.status ?? 1,
  });
  const skipPolicyEval = evaluateSkipAndIgnorePolicy({ root, staticScans, parsedRun });
  const enrichedTestSummary = {
    ...parsedRun,
    allowedIgnoredCases: skipPolicyEval.allowedIgnoredCases,
    unexpectedSkipCount: skipPolicyEval.unexpectedSkipCount,
  };

  const recordFailureStrike = (failReasonCode, extraMeta = {}) => {
    const prevEntry = breaker[breakerScopeKey];
    const nextStrikes = Number(prevEntry?.strikes || 0) + 1;
    breaker[breakerScopeKey] = {
      ...(prevEntry && Array.isArray(prevEntry.usedEvidenceHashes) ? { usedEvidenceHashes: prevEntry.usedEvidenceHashes } : {}),
      strikes: nextStrikes,
      taskId,
      failureKey,
      lastFailureCode: failReasonCode,
      lastFailedAt: new Date().toISOString(),
    };
    atomicWriteJson(breakerPath, breaker);

    const firstFailPath = join(auditDir, `first-failure-${taskId}.json`);
    if (!existsSync(firstFailPath) && failReasonCode === 'VERIFY_FAILED') {
      atomicWriteJson(firstFailPath, {
        ok: false,
        taskId,
        failureKey,
        capturedAt: new Date().toISOString(),
        command: [verifyCmd, ...verifyArgs],
        exitCode: res.status ?? 1,
        stdout: scrubText(res.stdout),
        stderr: scrubText(res.stderr),
        failedTestFiles: referencedTestRels,
        failedCaseNames: parsedRun.failedCases,
        frozenManifestSha256: manifestSha256,
        sourceSnapshot: effectiveReadOnly ? undefined : captureSmallSourceContents(root, frozenFiles),
      });
    }
    return failVerify({
      ok: false,
      stage: 'verification',
      code: failReasonCode,
      strikes: nextStrikes,
      firstFailurePreservedAt: existsSync(firstFailPath) ? firstFailPath : null,
      exitCode: res.status ?? 1,
      ...extraMeta,
    });
  };

  if (parsedRun.isSyntaxOnly && (existingContractInfo || !allowPartialDebug)) {
    return failVerify({
      ok: false,
      stage: 'verification',
      code: 'VERIFY_SYNTAX_ONLY_NOT_ACCEPTED',
      reason: parsedRun.isReadOnlyTextInspection
        ? '仅阅读文本/搜索文件内容未执行任何业务测试，不得作为任务验证通过'
        : '仅语法或静态检查 (py_compile / --check / cargo check / analyze) 未实际执行任何用例，不得作为任务验证通过',
    });
  }

  const exitZero = res.status === 0 && !res.error;
  if (!exitZero) {
    const spawnErrMeta = res?.error
      ? {
          spawnErrorCode: `SPAWN_ERROR_${res.error.code || 'UNKNOWN'}`,
          stderr: scrubText(res.stderr),
          reason: `命令启动失败 (SPAWN_ERROR_${res.error.code || 'UNKNOWN'}): ${res.error.message || String(res.error)}`,
        }
      : {};
    return recordFailureStrike('VERIFY_FAILED', spawnErrMeta);
  }

  if (parsedRun.isTestRunner) {
    if (skipPolicyEval.blocked) {
      return failVerify({
        ok: false,
        stage: 'verification',
        code: 'VERIFY_SKIPPED_OR_TODO_REJECTED',
        skippedCases: parsedRun.skippedCases,
        todoCases: parsedRun.todoCases,
        unexpectedStaticIgnores: skipPolicyEval.unexpectedStaticIgnores,
        unattributedIgnoreCount: skipPolicyEval.unattributedIgnoreCount,
        unexpectedRuntimeSkips: skipPolicyEval.unexpectedRuntimeSkips,
        hiddenRuntimeSkipCount: skipPolicyEval.hiddenRuntimeSkipCount,
        reason: '检测到未列入显式白名单的 SKIP/ignore 或 TODO，拒绝将跳过项判定为验证通过',
      });
    }
    if (parsedRun.realPassedCount <= 0) {
      return failVerify({
        ok: false,
        stage: 'verification',
        code: 'VERIFY_ZERO_REAL_PASSED_TESTS',
        reason: '测试进程虽退出 0，但真实通过用例数为 0，拒绝假绿',
      });
    }
  }

  if (rootDiff.drifted.length > 0) {
    return failVerify({
      ok: false,
      stage: 'post_verify_freeze_check',
      code: 'FROZEN_CANDIDATE_MUTATED_AFTER_VERIFY',
      mutated: rootDiff.drifted,
      added: rootDiff.added,
      removed: rootDiff.removed,
      modified: rootDiff.modified,
    });
  }

  const firstFailPath = join(auditDir, `first-failure-${taskId}.json`);
  if (!allowPartialDebug && existsSync(firstFailPath)) {
    try {
      const ffDoc = JSON.parse(readFileSync(firstFailPath, 'utf8'));
      const ffFiles = Array.isArray(ffDoc.failedTestFiles) ? ffDoc.failedTestFiles : [];
      const ffCases = Array.isArray(ffDoc.failedCaseNames) ? ffDoc.failedCaseNames : [];
      if (ffFiles.length > 0) {
        const missingFiles = ffFiles.filter((f) => !referencedTestRels.includes(f));
        if (missingFiles.length > 0) {
          return failVerify({
            ok: false,
            stage: 'target_reverification',
            code: 'TARGET_FAILURE_FILE_NOT_RUN',
            unresolvedFiles: missingFiles,
            reason: `当前任务存在未解决首败文件 (${missingFiles.join(', ')})，运行无关检查不能标记该任务通过`,
          });
        }
      }
      if (ffCases.length > 0) {
        const missingCases = ffCases.filter((c) => !hasMatchedCaseIdentity(c, parsedRun.passedCases));
        if (missingCases.length > 0) {
          return failVerify({
            ok: false,
            stage: 'target_reverification',
            code: 'TARGET_FAILURE_CASE_MISSING_OR_UNVERIFIED',
            missingCases,
            reason: `首败中的目标失败用例 (${missingCases.join(', ')}) 在本次运行中缺失或未真实通过`,
          });
        }
      }
    } catch {}
  }

  const mandatoryRegressionsVerified = [];
  if (existingContractInfo && !effectiveReadOnly && !allowPartialDebug) {
    const mandatoryScan = collectMandatoryRegressionEntries(root, auditDir, frozenFiles);
    if (!mandatoryScan.ok) {
      return failVerify({
        ok: false,
        stage: 'mandatory_regression',
        code: 'MANDATORY_REGRESSION_MANIFEST_OR_FILE_MISSING',
        manifestIssues: mandatoryScan.issues,
        reason: `回归清单损坏或声明的必跑回归测试文件缺失: ${mandatoryScan.issues.map((i) => `${i.code}:${i.relPath || i.path || ''}`).join(', ')}`,
      });
    }
    const failedRegressions = [];
    for (const entry of mandatoryScan.entries) {
      if (
        referencedTestRels.includes(entry.relPath) &&
        entry.requiredCases.every((c) => hasMatchedCaseIdentity(c, parsedRun.passedCases))
      ) {
        mandatoryRegressionsVerified.push({
          relPath: entry.relPath,
          source: entry.source,
          passedCount: parsedRun.realPassedCount,
          passedCases: parsedRun.passedCases,
        });
        continue;
      }
      const regRes = runSingleNodeTestSuite(root, entry.relPath, entry.requiredCases, entry.verifyCmd, entry.verifyArgs);
      if (!regRes.ok) {
        failedRegressions.push({
          relPath: entry.relPath,
          source: entry.source,
          exitCode: regRes.exitCode,
          staticSkipOrTodo: regRes.staticSkipOrTodo,
          missingCases: regRes.missingCases,
        });
      } else {
        mandatoryRegressionsVerified.push({
          relPath: entry.relPath,
          source: entry.source,
          passedCount: regRes.parsed.realPassedCount,
          passedCases: regRes.parsed.passedCases,
        });
      }
    }
    if (failedRegressions.length > 0) {
      return failVerify({
        ok: false,
        stage: 'mandatory_regression',
        code: 'MANDATORY_REGRESSION_FAILED',
        failedRegressions,
        reason: `项目必跑回归用例未通过 (${failedRegressions.map((f) => f.relPath).join(', ')})，检测到旧错复发或回归破坏`,
      });
    }
  }

  const prevEntryOnPass = breaker[breakerScopeKey];
  breaker[breakerScopeKey] = {
    ...(prevEntryOnPass && Array.isArray(prevEntryOnPass.usedEvidenceHashes) ? { usedEvidenceHashes: prevEntryOnPass.usedEvidenceHashes } : {}),
    strikes: 0,
    taskId,
    failureKey,
    passedAt: new Date().toISOString(),
  };
  atomicWriteJson(breakerPath, breaker);

  if (!existingContractInfo || allowPartialDebug) {
    const debugResultPath = join(auditDir, `debug-verify-${taskId}.json`);
    atomicWriteJson(debugResultPath, {
      ok: true,
      scope: 'single_command_debug',
      deliveryQualified: false,
      hasContract: Boolean(existingContractInfo),
      taskId,
      verifiedAt: new Date().toISOString(),
      command: [verifyCmd, ...verifyArgs],
      exitCode: 0,
      testSummary: enrichedTestSummary,
      manifestSha256,
      frozenFiles: frozenRecord.files,
    });
    return {
      ok: true,
      code: allowPartialDebug ? 'PARTIAL_DEBUG_VERIFIED' : 'SINGLE_COMMAND_FROZEN_NO_CONTRACT',
      scope: 'single_command_debug',
      deliveryQualified: false,
      auditDir,
      frozenPath,
      verifyResultPath: debugResultPath,
      manifestSha256,
      frozenFiles: frozenRecord.files,
      testSummary: enrichedTestSummary,
    };
  }

  const nowVerifiedIso = new Date().toISOString();
  const verifyResultPath = join(auditDir, `verify-pass-${taskId}.json`);
  atomicWriteJson(verifyResultPath, {
    ok: true,
    schema: 4,
    taskId,
    contractRevision: existingContractInfo.contract.revision || 1,
    validForCurrentContract: true,
    invalidatedByLaterFailure: false,
    deliveryQualified: true,
    verifiedAt: nowVerifiedIso,
    command: [verifyCmd, ...verifyArgs],
    executedTestFiles: referencedTestRels,
    testSummary: enrichedTestSummary,
    mandatoryRegressionsVerified,
    exitCode: 0,
    manifestSha256,
    frozenFiles: frozenRecord.files,
    firstFailureStillPreserved: existsSync(firstFailPath),
  });
  atomicWriteJson(join(auditDir, `verify-latest-${taskId}.json`), {
    ok: true,
    taskId,
    code: 'VERIFIED_ON_FROZEN_CANDIDATE',
    failureKey,
    manifestSha256,
    at: nowVerifiedIso,
  });
  return {
    ok: true,
    code: 'VERIFIED_ON_FROZEN_CANDIDATE',
    deliveryQualified: true,
    auditDir,
    frozenPath,
    verifyResultPath,
    manifestSha256,
    frozenFiles: frozenRecord.files,
    testSummary: enrichedTestSummary,
    mandatoryRegressionsVerified,
  };
}

export function verifyFrozenCandidateUnchanged(projectDir) {
  const root = resolve(projectDir);
  const frozenPath = join(root, '.audit', 'frozen-candidate.json');
  if (!existsSync(frozenPath)) return { ok: false, code: 'NO_FROZEN_CANDIDATE', drifted: [], added: [], removed: [], modified: [] };
  const frozen = JSON.parse(readFileSync(frozenPath, 'utf8'));
  const current = collectProjectSourceHashes(root);
  const diff = diffHashMaps(frozen.files, current);
  return {
    ok: diff.drifted.length === 0,
    code: diff.drifted.length === 0 ? 'OK' : 'FROZEN_CANDIDATE_MUTATED_AFTER_VERIFY',
    drifted: diff.drifted,
    added: diff.added,
    removed: diff.removed,
    modified: diff.modified,
  };
}

const CHECKPOINT_DONE_PHASE_RE = /^(?:completed|done|delivered|closed|finished)$/i;
const CHECKPOINT_EMPTY_NEXT_RE = /^(?:none|null|n\/a|无|已完成|无需续跑|done|completed)$/i;

function isCheckpointRecordCompleted(cp) {
  if (!cp || typeof cp !== 'object') return false;
  const phase = String(cp.phase || '').trim();
  if (!CHECKPOINT_DONE_PHASE_RE.test(phase)) return false;
  const unverifiedCount = Array.isArray(cp.unverified) ? cp.unverified.length : 0;
  if (unverifiedCount > 0) return false;
  const unresolvedEffects = Array.isArray(cp.pendingEffects)
    ? cp.pendingEffects.filter((e) => e && (e.state === 'UNKNOWN' || e.state === 'IN_FLIGHT'))
    : [];
  if (unresolvedEffects.length > 0) return false;
  const next = String(cp.nextStep || '').trim();
  return !next || CHECKPOINT_EMPTY_NEXT_RE.test(next);
}

function validateSafeFilePathAccess(rawPath, { root, policy = null, allowAuditDir = false, allowExternalNonSensitive = false } = {}) {
  if (!rawPath || typeof rawPath !== 'string' || !rawPath.trim() || rawPath.includes('\0')) {
    return { allowed: false, reason: 'INVALID_PATH', abs: null, rel: null, exists: false };
  }
  const rootAbs = resolve(root);
  const rootReal = realpathSafe(rootAbs);
  const effPolicy = policy || loadTrustedProjectExclusions(rootAbs);
  const abs = isAbsolute(rawPath) ? resolve(rawPath) : resolve(rootAbs, rawPath);
  const absNorm = normalizePathForScan(abs);

  for (const re of BUILT_IN_PRIVATE_PATH_RES) {
    if (re.test(absNorm)) {
      return { allowed: false, reason: 'BUILT_IN_PRIVATE_PATH', abs, rel: null, exists: false };
    }
  }
  const absSegs = absNorm.split('/').filter(Boolean);
  for (const seg of absSegs) {
    if (BUILT_IN_PRIVATE_DIR_NAMES.has(seg)) {
      return { allowed: false, reason: 'BUILT_IN_PRIVATE_DIR', abs, rel: null, exists: false };
    }
  }

  const relRaw = relative(rootAbs, abs);
  const insideRoot = Boolean(relRaw && !relRaw.startsWith('..') && !isAbsolute(relRaw));
  const relNorm = insideRoot ? relRaw.replace(/\\/g, '/') : null;

  if (!insideRoot && !allowExternalNonSensitive) {
    return { allowed: false, reason: 'OUTSIDE_PROJECT_ROOT', abs, rel: null, exists: false };
  }

  if (insideRoot && relNorm) {
    const relLower = relNorm.toLowerCase();
    const relSegs = relLower.split('/').filter(Boolean);
    if (!allowAuditDir && relSegs[0] === '.audit') {
      return { allowed: false, reason: 'AUDIT_DIR_NOT_ALLOWED', abs, rel: relNorm, exists: false };
    }
    for (const prefix of effPolicy.accepted || []) {
      if (relLower === prefix || relLower.startsWith(`${prefix}/`)) {
        return { allowed: false, reason: 'TRUSTED_PROJECT_SENSITIVE_EXCLUSION', abs, rel: relNorm, exists: false };
      }
    }

    const segs = relNorm.split('/').filter(Boolean);
    let targetExists = false;
    let leafStat = null;
    for (let i = 0; i < segs.length; i++) {
      const curRel = segs.slice(0, i + 1).join('/');
      const curAbs = join(rootAbs, curRel);
      let lst;
      try {
        lst = lstatSync(curAbs);
      } catch (err) {
        if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
          targetExists = false;
          leafStat = null;
          break;
        }
        return { allowed: false, reason: 'STAT_FAILED', abs, rel: relNorm, exists: false };
      }
      if (lst.isSymbolicLink()) {
        return { allowed: false, reason: 'SYMLINK_OR_JUNCTION_IN_PATH', blockedSegment: curRel, abs, rel: relNorm, exists: false };
      }
      const realCur = realpathSafe(curAbs);
      const realCurNorm = normalizePathForScan(realCur);
      for (const re of BUILT_IN_PRIVATE_PATH_RES) {
        if (re.test(realCurNorm)) {
          return { allowed: false, reason: 'REALPATH_TARGETS_EXCLUDED_PRIVATE_PATH', blockedSegment: curRel, abs, rel: relNorm, exists: false };
        }
      }
      for (const s of realCurNorm.split('/').filter(Boolean)) {
        if (BUILT_IN_PRIVATE_DIR_NAMES.has(s)) {
          return { allowed: false, reason: 'REALPATH_TARGETS_EXCLUDED_PRIVATE_DIR', blockedSegment: curRel, abs, rel: relNorm, exists: false };
        }
      }
      const expectedReal = resolve(rootReal, curRel);
      const realRelFromRoot = relative(rootReal, realCur).replace(/\\/g, '/');
      if (!realRelFromRoot || realRelFromRoot.startsWith('..') || isAbsolute(realRelFromRoot)) {
        return { allowed: false, reason: 'REALPATH_ESCAPES_PROJECT_ROOT', blockedSegment: curRel, abs, rel: relNorm, exists: false };
      }
      if (realCurNorm !== normalizePathForScan(expectedReal)) {
        return { allowed: false, reason: 'REPARSE_OR_LINK_REDIRECT_BLOCKED', blockedSegment: curRel, abs, rel: relNorm, exists: false };
      }
      const realRelLower = realRelFromRoot.toLowerCase();
      for (const prefix of effPolicy.accepted || []) {
        if (realRelLower === prefix || realRelLower.startsWith(`${prefix}/`)) {
          return { allowed: false, reason: 'REALPATH_TARGETS_PROJECT_SENSITIVE_EXCLUSION', blockedSegment: curRel, abs, rel: relNorm, exists: false };
        }
      }
      if (i === segs.length - 1) {
        targetExists = true;
        leafStat = lst;
      }
    }
    return { allowed: true, reason: null, abs, rel: relNorm, exists: targetExists, lst: leafStat };
  }

  const rootMatch = /^(?:[A-Za-z]:\\|\/)/.exec(abs);
  const driveRoot = rootMatch ? rootMatch[0] : '';
  const tailParts = abs.slice(driveRoot.length).split(/[\\/]+/).filter(Boolean);
  let cur = driveRoot;
  let targetExists = false;
  let leafStat = null;
  for (let i = 0; i < tailParts.length; i++) {
    cur = join(cur, tailParts[i]);
    let lst;
    try {
      lst = lstatSync(cur);
    } catch (err) {
      if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
        targetExists = false;
        leafStat = null;
        break;
      }
      return { allowed: false, reason: 'STAT_FAILED', abs, rel: null, exists: false };
    }
    if (lst.isSymbolicLink()) {
      return { allowed: false, reason: 'SYMLINK_OR_JUNCTION_IN_PATH', blockedSegment: cur, abs, rel: null, exists: false };
    }
    const realCur = realpathSafe(cur);
    const realCurNorm = normalizePathForScan(realCur);
    for (const re of BUILT_IN_PRIVATE_PATH_RES) {
      if (re.test(realCurNorm)) {
        return { allowed: false, reason: 'REALPATH_TARGETS_EXCLUDED_PRIVATE_PATH', blockedSegment: cur, abs, rel: null, exists: false };
      }
    }
    for (const s of realCurNorm.split('/').filter(Boolean)) {
      if (BUILT_IN_PRIVATE_DIR_NAMES.has(s)) {
        return { allowed: false, reason: 'REALPATH_TARGETS_EXCLUDED_PRIVATE_DIR', blockedSegment: cur, abs, rel: null, exists: false };
      }
    }
    if (i === tailParts.length - 1) {
      targetExists = true;
      leafStat = lst;
    }
  }
  return { allowed: true, reason: null, abs, rel: null, exists: targetExists, lst: leafStat };
}

export function inspectStudioCheckpoint(projectDir) {
  const root = resolve(projectDir);
  const policy = loadTrustedProjectExclusions(root);
  const latestPath = join(root, '.audit', 'checkpoints', 'latest.json');
  const pathCheck = validateSafeFilePathAccess('.audit/checkpoints/latest.json', { root, policy, allowAuditDir: true });
  if (!pathCheck.allowed) {
    return {
      state: 'corrupt',
      code: 'CHECKPOINT_PATH_BLOCKED',
      blockedByPathPolicy: true,
      latestPath,
      reason: pathCheck.reason,
      blockedSegment: pathCheck.blockedSegment || null,
    };
  }
  if (!pathCheck.exists || !pathCheck.lst?.isFile()) {
    const auditCheck = validateSafeFilePathAccess('.audit', { root, policy, allowAuditDir: true });
    let legacyFiles = [];
    if (auditCheck.allowed && auditCheck.exists && auditCheck.lst?.isDirectory()) {
      try {
        legacyFiles = readdirSync(auditCheck.abs).filter((f) => f.startsWith('checkpoint-') && f.endsWith('.json')).sort();
      } catch {}
    }
    return {
      state: legacyFiles.length ? 'legacy_mismatch' : 'none',
      latestPath,
      legacyFiles,
    };
  }
  let cp;
  try {
    cp = JSON.parse(readFileSync(pathCheck.abs, 'utf8'));
  } catch (err) {
    return {
      state: 'corrupt',
      code: 'CHECKPOINT_CORRUPT',
      latestPath,
      reason: `JSON_PARSE_FAILED:${err instanceof Error ? err.message : String(err)}`,
    };
  }
  if (!cp || typeof cp !== 'object' || Array.isArray(cp) || typeof cp.taskId !== 'string' || !cp.taskId.trim() || typeof cp.phase !== 'string' || !cp.phase.trim()) {
    return {
      state: 'corrupt',
      code: 'CHECKPOINT_CORRUPT',
      latestPath,
      reason: 'MISSING_REQUIRED_TASK_OR_PHASE_FIELDS',
    };
  }
  const completed = isCheckpointRecordCompleted(cp);
  return {
    state: completed ? 'completed' : 'in_progress',
    latestPath,
    taskId: scrubText(cp.taskId),
    phase: scrubText(cp.phase),
    generation: Number.isInteger(cp.generation) ? cp.generation : null,
    unverifiedCount: Array.isArray(cp.unverified) ? cp.unverified.length : 0,
    pendingEffectsCount: Array.isArray(cp.pendingEffects)
      ? cp.pendingEffects.filter((e) => e && (e.state === 'UNKNOWN' || e.state === 'IN_FLIGHT')).length
      : 0,
    nextStep: scrubText(cp.nextStep || ''),
    inheritedPermissions: { liveFunds: false, productionRelease: false },
  };
}

export function saveStudioCheckpoint({
  projectDir,
  coordDir,
  resource,
  lease,
  taskId,
  phase,
  verified = [],
  unverified = [],
  pendingEffects = [],
  nextStep,
  now = Date.now(),
}) {
  if (!lease || typeof lease !== 'object') throw new Error('CHECKPOINT_LEASE_REQUIRED');
  assertStudioFencing({ coordDir, resource, token: lease.token, generation: lease.generation, now });
  const root = resolve(projectDir);
  const policy = loadTrustedProjectExclusions(root);
  const latestCheck = validateSafeFilePathAccess('.audit/checkpoints/latest.json', { root, policy, allowAuditDir: true });
  if (!latestCheck.allowed) {
    throw new Error(`CHECKPOINT_PATH_BLOCKED:${latestCheck.reason}:${latestCheck.blockedSegment || 'latest.json'}`);
  }
  const historyCheck = validateSafeFilePathAccess('.audit/checkpoints/history.jsonl', { root, policy, allowAuditDir: true });
  if (!historyCheck.allowed) {
    throw new Error(`CHECKPOINT_PATH_BLOCKED:${historyCheck.reason}:${historyCheck.blockedSegment || 'history.jsonl'}`);
  }
  const cpDir = join(root, '.audit', 'checkpoints');
  mkdirSync(cpDir, { recursive: true });
  const normalizedVerified = verified.map((v) =>
    typeof v === 'string'
      ? { id: scrubText(v), files: [], immutable: false }
      : {
          id: scrubText(v.id),
          files: Array.isArray(v.files) ? v.files.map((f) => String(f).replace(/\\/g, '/')) : [],
          immutable: Boolean(v.immutable),
        },
  );
  const sanitizedEffects = sanitizeForExternalReport(Array.isArray(pendingEffects) ? pendingEffects : []);
  const record = {
    schema: 3,
    taskId: scrubText(taskId),
    phase: scrubText(phase),
    generation: lease.generation,
    owner: scrubText(lease.owner),
    timestamp: new Date(now).toISOString(),
    fileHashes: collectProjectSourceHashes(root),
    verified: verified.map((v) => (typeof v === 'string' ? scrubText(v) : scrubText(v.id))),
    verifiedMeta: normalizedVerified,
    unverified: unverified.map(scrubText),
    pendingEffects: sanitizedEffects,
    nextStep: scrubText(nextStep ?? ''),
    inheritedPermissions: { liveFunds: false, productionRelease: false },
  };
  const latestPath = latestCheck.abs;
  atomicWriteJson(latestPath, record);
  appendFileSync(historyCheck.abs, `${JSON.stringify(record)}\n`, 'utf8');
  return { latestPath, record };
}

function classifyVerifiedAfterDrift(cp, driftedFiles) {
  const driftedSet = new Set(driftedFiles);
  const metas = Array.isArray(cp.verifiedMeta) && cp.verifiedMeta.length
    ? cp.verifiedMeta
    : (cp.verified || []).map((id) => ({ id, files: [], immutable: false }));
  const skipVerified = [];
  const mustReverify = [];

  for (const entry of metas) {
    const id = String(entry.id || '');
    const normId = id.replace(/\\/g, '/');
    const explicitFiles = Array.isArray(entry.files) ? entry.files.map((f) => String(f).replace(/\\/g, '/')).filter(Boolean) : [];
    if (driftedFiles.length === 0) {
      skipVerified.push(id);
      continue;
    }
    if (entry.immutable === true && !driftedSet.has(normId) && !explicitFiles.some((f) => driftedSet.has(f))) {
      skipVerified.push(id);
      continue;
    }
    if (explicitFiles.length > 0 && !driftedSet.has(normId) && !explicitFiles.some((f) => driftedSet.has(f))) {
      skipVerified.push(id);
      continue;
    }
    mustReverify.push(id);
  }
  return { skipVerified, mustReverify };
}

function reconcilePendingEffectsOnDisk(root, pendingEffects, cpTaskId = '') {
  const reconciled = [];
  const stillUnknown = [];
  const policy = loadTrustedProjectExclusions(root);
  for (const eff of Array.isArray(pendingEffects) ? pendingEffects : []) {
    if (!eff || (eff.state !== 'UNKNOWN' && eff.state !== 'IN_FLIGHT')) continue;
    if (!eff.targetPath || typeof eff.targetPath !== 'string' || !eff.targetPath.trim()) {
      stillUnknown.push(eff);
      continue;
    }
    const targetCheck = validateSafeFilePathAccess(eff.targetPath, {
      root,
      policy,
      allowAuditDir: false,
      allowExternalNonSensitive: true,
    });
    if (!targetCheck.allowed) {
      stillUnknown.push({
        ...eff,
        observedOnDisk: false,
        blockedByPathPolicy: true,
        doNotRepeat: true,
        reconcileReason: `EFFECT_TARGET_PATH_BLOCKED:${targetCheck.reason}`,
      });
      continue;
    }
    if (typeof eff.receiptPath === 'string' && eff.receiptPath.trim()) {
      const receiptCheck = validateSafeFilePathAccess(eff.receiptPath, {
        root,
        policy,
        allowAuditDir: true,
        allowExternalNonSensitive: true,
      });
      if (!receiptCheck.allowed) {
        stillUnknown.push({
          ...eff,
          observedOnDisk: false,
          blockedByPathPolicy: true,
          doNotRepeat: true,
          reconcileReason: `EFFECT_RECEIPT_PATH_BLOCKED:${receiptCheck.reason}`,
        });
        continue;
      }
      if (targetCheck.exists && targetCheck.lst?.isFile()) {
        const sha = sha256File(targetCheck.abs);
        if (receiptCheck.exists && receiptCheck.lst?.isFile()) {
          try {
            const receipt = JSON.parse(readFileSync(receiptCheck.abs, 'utf8'));
            const taskMatched = Boolean(cpTaskId && receipt?.taskId === cpTaskId);
            const shaMatched = !receipt?.targetSha256 || String(receipt.targetSha256).toLowerCase() === sha;
            if (receipt?.ok === true && taskMatched && shaMatched) {
              reconciled.push({
                ...eff,
                reconciledState: 'ALREADY_COMPLETED_DO_NOT_REPEAT',
                verificationBasis: 'task_bound_receipt_matched',
                observedSha256: sha,
              });
              continue;
            }
          } catch {}
        }
      }
    }
    if (targetCheck.exists && targetCheck.lst?.isFile()) {
      const sha = sha256File(targetCheck.abs);
      const hasValidExpectedHash = typeof eff.expectedSha256 === 'string' && /^[0-9a-f]{64}$/i.test(eff.expectedSha256.trim());
      if (hasValidExpectedHash) {
        if (eff.expectedSha256.trim().toLowerCase() === sha) {
          reconciled.push({
            ...eff,
            reconciledState: 'ALREADY_COMPLETED_DO_NOT_REPEAT',
            verificationBasis: 'expected_sha256_matched',
            observedSha256: sha,
          });
          continue;
        }
        stillUnknown.push({
          ...eff,
          observedOnDisk: true,
          observedSha256: sha,
          reconcileReason: 'EXPECTED_SHA256_MISMATCH',
        });
        continue;
      }
      if (
        typeof eff.expectedContent === 'string' &&
        eff.expectedContent.length > 0 &&
        cpTaskId &&
        typeof eff.expectedTaskMarker === 'string' &&
        eff.expectedTaskMarker === cpTaskId
      ) {
        try {
          const text = readFileSync(targetCheck.abs, 'utf8');
          if (text.includes(eff.expectedContent) && text.includes(cpTaskId)) {
            reconciled.push({
              ...eff,
              reconciledState: 'ALREADY_COMPLETED_DO_NOT_REPEAT',
              verificationBasis: 'task_bound_content_matched',
              observedSha256: sha,
            });
            continue;
          }
        } catch {}
      }
      stillUnknown.push({
        ...eff,
        observedOnDisk: true,
        observedSha256: sha,
        reconcileReason: 'UNVERIFIED_EXISTING_FILE_REQUIRES_TASK_CONTENT_OR_RECEIPT_CHECK',
      });
      continue;
    }
    stillUnknown.push(eff);
  }
  return { reconciled, stillUnknown };
}

export function resumeStudioCheckpoint({
  projectDir,
  coordDir,
  resource,
  newOwner,
  capabilities = { canWrite: false, canExec: false },
  additionalRequest = '',
  eventId = '',
  now = Date.now(),
}) {
  if (!projectDir || !coordDir || !resource || !newOwner) throw new Error('RESUME_ARGS_REQUIRED');
  const root = resolve(projectDir);
  const policy = loadTrustedProjectExclusions(root);
  const latestCheck = validateSafeFilePathAccess('.audit/checkpoints/latest.json', { root, policy, allowAuditDir: true });
  if (!latestCheck.allowed) {
    throw new Error(`CHECKPOINT_PATH_BLOCKED:${latestCheck.reason}:${latestCheck.blockedSegment || 'latest.json'}`);
  }
  if (!latestCheck.exists || !latestCheck.lst?.isFile()) throw new Error('CHECKPOINT_MISSING');
  let cp;
  try {
    cp = JSON.parse(readFileSync(latestCheck.abs, 'utf8'));
  } catch (err) {
    throw new Error(`CHECKPOINT_CORRUPT:${err instanceof Error ? err.message : String(err)}`);
  }
  if (!cp || typeof cp !== 'object' || Array.isArray(cp) || typeof cp.taskId !== 'string' || !cp.taskId.trim() || typeof cp.phase !== 'string' || !cp.phase.trim()) {
    throw new Error('CHECKPOINT_CORRUPT:MISSING_TASK_OR_PHASE');
  }

  const currentHashes = collectProjectSourceHashes(root);
  const diff = diffHashMaps(cp.fileHashes, currentHashes);
  const { skipVerified, mustReverify } = classifyVerifiedAfterDrift(cp, diff.drifted);
  const { reconciled: reconciledEffects, stillUnknown: unknownEffects } = reconcilePendingEffectsOnDisk(
    root,
    cp.pendingEffects,
    cp.taskId,
  );

  const strippedResumePhrase = String(additionalRequest || '')
    .replace(/^(?:继续上次任务|继续上个任务|接着上次继续|接着做|继续执行)[，,。；;！!\s]*/i, '')
    .trim();

  if (isCheckpointRecordCompleted(cp) && !strippedResumePhrase) {
    return {
      ok: true,
      mode: 'already_completed',
      alreadyCompleted: true,
      taskId: scrubText(cp.taskId),
      phase: scrubText(cp.phase),
      generation: cp.generation,
      driftedFiles: diff.drifted,
      skipVerified,
      mustReverify: [],
      reconciledEffects,
      unknownEffects: [],
      requiresEffectReconciliation: false,
      inheritedPermissions: { liveFunds: false, productionRelease: false },
      nextStep: null,
    };
  }

  if (!capabilities.canWrite || !capabilities.canExec) {
    return {
      ok: true,
      mode: 'advisory_only',
      verificationStatus: 'UNEXECUTED',
      canClaimPass: false,
      taskId: scrubText(cp.taskId),
      phase: scrubText(cp.phase),
      driftedFiles: diff.drifted,
      skipVerified,
      mustReverify,
      reconciledEffects,
      unknownEffects,
      requiresEffectReconciliation: unknownEffects.length > 0,
      inheritedPermissions: { liveFunds: false, productionRelease: false },
      nextStep: unknownEffects.length > 0 ? 'RECONCILE_UNKNOWN_EFFECTS_FIRST' : scrubText(cp.nextStep || ''),
    };
  }

  const claimed = acquireStudioLease({ coordDir, resource, owner: newOwner, now });
  if (!claimed.acquired) {
    return {
      ok: false,
      mode: 'takeover_rejected',
      code: claimed.reason === 'RESOURCE_BUSY' ? 'LIVE_LEASE_PROTECTED' : claimed.reason,
      holder: claimed.holder ? sanitizeForExternalReport(claimed.holder) : null,
      driftedFiles: diff.drifted,
      inheritedPermissions: { liveFunds: false, productionRelease: false },
    };
  }

  let amendment = null;
  if (strippedResumePhrase && cp.taskId) {
    amendment = amendOnePageContract({
      projectDir: root,
      taskId: cp.taskId,
      additionalRequest: strippedResumePhrase,
      eventId,
    });
  }

  return {
    ok: true,
    mode: 'active_takeover',
    takeoverReason: claimed.takeoverReason,
    newLease: claimed.lease,
    supersededGeneration: cp.generation,
    skipVerified,
    mustReverify,
    driftedFiles: diff.drifted,
    addedFiles: diff.added,
    removedFiles: diff.removed,
    modifiedFiles: diff.modified,
    reconciledEffects,
    unknownEffects,
    requiresEffectReconciliation: unknownEffects.length > 0,
    contractAmendment: amendment ? { revision: amendment.contract.revision, deduplicated: amendment.deduplicated, addedRequirements: amendment.addedRequirements || [] } : null,
    inheritedPermissions: { liveFunds: false, productionRelease: false },
    nextStep:
      unknownEffects.length > 0
        ? 'RECONCILE_UNKNOWN_EFFECTS_FIRST'
        : amendment && !amendment.deduplicated
          ? `VERIFY_AMENDED_REQUIREMENTS_REV_${amendment.contract.revision}`
          : mustReverify.length > 0
            ? `REVERIFY_DRIFTED:${mustReverify.join(',')}`
            : scrubText(cp.nextStep || ''),
  };
}

function executeAndVerifyRegressionTest(root, relPath, verifyCmd, verifyArgs, requiredCases = []) {
  const absTarget = resolve(root, relPath);
  const normRel = relPath.replace(/\\/g, '/');
  const defaultRunner = resolveDefaultRegressionRunner(root, normRel);
  const cmd = verifyCmd || defaultRunner.cmd;
  const customArgs = Array.isArray(verifyArgs) && verifyArgs.length > 0 ? verifyArgs.map((a) => String(a ?? '')) : null;
  const args = customArgs || defaultRunner.args;

  const sem = detectCommandSemantics(cmd, args);
  if (sem.isSyntaxOnly) {
    throw new Error(`LESSON_SYNTAX_CHECK_NOT_EXECUTION:${normRel}`);
  }

  if (customArgs) {
    const isCargoTarget = sem.runnerKind === 'cargo' && normRel.endsWith('.rs');
    const isUnittestDiscover = sem.runnerKind === 'unittest' && customArgs.includes('discover');
    const referencesTarget =
      isCargoTarget ||
      customArgs.some((a) => {
        const s = a.trim();
        if (!s || s.startsWith('-')) return false;
        const resolvedArg = isAbsolute(s) ? resolve(s) : resolve(root, s);
        const normArg = normalizePathForScan(resolvedArg);
        const normAbs = normalizePathForScan(absTarget);
        if (normArg === normAbs) return true;
        if (normRel.startsWith('app/') && normalizePathForScan(resolve(root, 'app', s)) === normAbs) return true;
        if (isUnittestDiscover && existsSync(resolvedArg) && statSync(resolvedArg).isDirectory() && normAbs.startsWith(`${normArg}/`)) {
          return true;
        }
        return false;
      });
    if (!referencesTarget) {
      throw new Error(`LESSON_VERIFY_ARGS_TARGET_MISMATCH:expected=${normRel},actual=${JSON.stringify(customArgs)}`);
    }
  }

  const staticScan = scanTestFileSourceMarkers(absTarget);
  if (staticScan.hasSkipOrTodoMarker) {
    throw new Error(`LESSON_REGRESSION_SKIPPED_OR_TODO_FORBIDDEN:${normRel}`);
  }

  const cleanEnv = { ...process.env };
  delete cleanEnv.NODE_TEST_CONTEXT;
  const run = spawnCommandCrossPlatform(cmd, args, {
    cwd: root,
    env: cleanEnv,
    encoding: 'utf8',
    windowsHide: true,
  });
  if (run.status !== 0 || run.error) {
    const errSuffix = run.error ? `:SPAWN_ERROR_${run.error.code || 'UNKNOWN'}` : '';
    throw new Error(`LESSON_REGRESSION_TEST_FAILED:${normRel}:exit=${run.status ?? 1}${errSuffix}`);
  }

  const parsed = parseTestRunnerOutput({
    cmd,
    args,
    stdout: run.stdout,
    stderr: run.stderr,
    exitCode: run.status ?? 0,
  });
  if (parsed.isSyntaxOnly) {
    throw new Error(`LESSON_SYNTAX_CHECK_NOT_EXECUTION:${normRel}`);
  }
  if (parsed.skipCount > 0 || parsed.todoCount > 0) {
    throw new Error(`LESSON_REGRESSION_SKIPPED_OR_TODO_FORBIDDEN:${normRel}`);
  }
  if (parsed.realPassedCount <= 0) {
    throw new Error(`LESSON_REGRESSION_EXECUTED_ZERO_TESTS:${normRel}`);
  }
  if (requiredCases.length > 0) {
    const missing = requiredCases.filter((c) => !hasMatchedCaseIdentity(c, parsed.passedCases));
    if (missing.length > 0) {
      throw new Error(`LESSON_TARGET_CASE_MISSING_FROM_EXECUTION:${normRel}:${missing.join(',')}`);
    }
  }
  return {
    command: [cmd, ...args],
    runnerKind: parsed.runnerKind,
    exitCode: 0,
    executedTests: parsed.realPassedCount,
    passedCases: parsed.passedCases,
    skipCount: 0,
    todoCount: 0,
  };
}

function verifyCounterfactualReintroductionInSandbox(root, regRelPath, regAbsPath, firstFailSnapshot, verifyCmd, verifyArgs) {
  if (!firstFailSnapshot || typeof firstFailSnapshot !== 'object' || Object.keys(firstFailSnapshot).length === 0) {
    return { verified: false, reason: 'NO_FIRST_FAILURE_SOURCE_SNAPSHOT' };
  }
  const hasNonTestDiff = Object.entries(firstFailSnapshot).some(([rel, oldContent]) => {
    if (rel === regRelPath || TEST_FILE_RE.test(rel)) return false;
    const curFull = join(root, rel);
    if (!existsSync(curFull)) return true;
    return readFileSync(curFull, 'utf8') !== oldContent;
  });
  if (!hasNonTestDiff) {
    return { verified: false, reason: 'NO_BUSINESS_SOURCE_DIFF_FROM_FIRST_FAILURE' };
  }

  const sb = mkdtempSync(join(tmpdir(), 'studio-reintro-proof-'));
  const sbNodeModules = join(sb, 'node_modules');
  let junctionMounted = false;
  try {
    copyProjectToIsolatedSandbox(root, sb);
    const srcNodeModules = join(root, 'node_modules');
    if (existsSync(srcNodeModules) && !existsSync(sbNodeModules)) {
      symlinkSync(srcNodeModules, sbNodeModules, 'junction');
      junctionMounted = true;
    }
    for (const [rel, oldContent] of Object.entries(firstFailSnapshot)) {
      if (rel === regRelPath || TEST_FILE_RE.test(rel)) continue;
      const dst = join(sb, rel);
      mkdirSync(dirname(dst), { recursive: true });
      writeFileSync(dst, oldContent, 'utf8');
    }
    const dstTest = join(sb, regRelPath);
    mkdirSync(dirname(dstTest), { recursive: true });
    copyFileSync(regAbsPath, dstTest);

    const defaultRunner = resolveDefaultRegressionRunner(root, regRelPath);
    const cmd = verifyCmd || defaultRunner.cmd;
    const args = Array.isArray(verifyArgs) && verifyArgs.length ? verifyArgs : defaultRunner.args;
    const cleanEnv = { ...process.env };
    delete cleanEnv.NODE_TEST_CONTEXT;
    if (/^cargo(?:\.exe)?$/i.test(basename(String(cmd || '')))) {
      cleanEnv.CARGO_TARGET_DIR = join(sb, '.cargo-target');
    }
    const run = spawnCommandCrossPlatform(cmd, args, {
      cwd: sb,
      env: cleanEnv,
      encoding: 'utf8',
      windowsHide: true,
    });
    if (run.status === 0 && !run.error) {
      throw new Error(`LESSON_COUNTERFACTUAL_REINTRODUCTION_DID_NOT_FAIL:${regRelPath}`);
    }
    return {
      verified: true,
      sandboxExitCode: run.status ?? 1,
    };
  } finally {
    if (junctionMounted) safeUnmountSandboxJunction(sbNodeModules);
    if (!existsSync(sbNodeModules)) {
      try { rmSync(sb, { recursive: true, force: true }); } catch {}
    }
  }
}

export function syncProjectRegressionGate({
  projectDir,
  defectId,
  symptom = '',
  regressionTestRelPath,
  requiredCases = [],
  verifyCmd = undefined,
  verifyArgs = undefined,
  supersedeDefectId = '',
  supersedeReason = '',
}) {
  if (!projectDir || !defectId || !regressionTestRelPath) {
    throw new Error('SYNC_REGRESSION_ARGS_REQUIRED');
  }
  const root = resolve(projectDir);
  const reg = resolveInside(root, regressionTestRelPath);
  if (!reg || !existsSync(reg.abs) || !isAcceptedRegressionTestFile(root, reg.rel)) {
    throw new Error(`SYNC_REGRESSION_INVALID_TEST:${regressionTestRelPath}`);
  }
  const execProof = executeAndVerifyRegressionTest(root, reg.rel, verifyCmd, verifyArgs, requiredCases);

  const manifestPath = join(root, 'tests', 'regression-manifest.json');
  let doc = { schema: 1, regressions: [] };
  if (existsSync(manifestPath)) {
    try {
      const parsed = JSON.parse(readFileSync(manifestPath, 'utf8'));
      if (parsed && Array.isArray(parsed.regressions)) doc = parsed;
    } catch {}
  }

  if (supersedeDefectId) {
    if (cleanMeaningful(supersedeReason).length < 6) {
      throw new Error('SYNC_REGRESSION_SUPERSEDE_REASON_REQUIRED');
    }
    for (const item of doc.regressions) {
      if (item.defectId === supersedeDefectId) {
        item.active = false;
        item.supersededBy = defectId;
        item.supersedeReason = scrubText(supersedeReason);
        item.supersededAt = new Date().toISOString();
      }
    }
  }

  const resolvedCases = requiredCases.length > 0 ? requiredCases : execProof.passedCases;
  const idx = doc.regressions.findIndex((x) => x.defectId === defectId);
  const record = {
    defectId,
    active: true,
    symptom: scrubText(symptom),
    regressionTestRelPath: reg.rel,
    requiredCases: resolvedCases,
    ...(verifyCmd ? { verifyCmd } : {}),
    ...(Array.isArray(verifyArgs) && verifyArgs.length ? { verifyArgs } : {}),
    updatedAt: new Date().toISOString(),
  };
  if (idx >= 0) doc.regressions[idx] = record;
  else doc.regressions.push(record);

  atomicWriteJson(manifestPath, doc);
  return { ok: true, manifestPath, record, executedTests: execProof.executedTests };
}

export function backfillStudioLesson({
  projectDir,
  taskId,
  defectId,
  symptom,
  rootCause,
  regressionTestRelPath,
  firstFailureEvidenceRelPath,
  fixPassEvidenceRelPath,
  regressionVerifyCmd,
  regressionVerifyArgs,
}) {
  if (!projectDir || !defectId || !symptom || !rootCause) {
    throw new Error('LESSON_REQUIRED_FIELDS_MISSING');
  }
  const root = resolve(projectDir);
  const reg = resolveInside(root, regressionTestRelPath);
  if (!reg || !existsSync(reg.abs)) {
    throw new Error(`LESSON_MISSING_REGRESSION_TEST:${regressionTestRelPath}`);
  }
  if (!isAcceptedRegressionTestFile(root, reg.rel)) {
    throw new Error(`LESSON_NOT_A_TEST_FILE:${reg.rel}`);
  }

  const ff = resolveInside(root, firstFailureEvidenceRelPath);
  if (!ff || !existsSync(ff.abs)) {
    throw new Error(`LESSON_MISSING_FIRST_FAILURE_EVIDENCE:${firstFailureEvidenceRelPath}`);
  }
  const fp = resolveInside(root, fixPassEvidenceRelPath);
  if (!fp || !existsSync(fp.abs)) {
    throw new Error(`LESSON_MISSING_FIX_PASS_EVIDENCE:${fixPassEvidenceRelPath}`);
  }

  const firstFailJson = JSON.parse(readFileSync(ff.abs, 'utf8'));
  const fixPassJson = JSON.parse(readFileSync(fp.abs, 'utf8'));
  const boundTaskId = taskId || fixPassJson.taskId || firstFailJson.taskId;
  if (!boundTaskId) throw new Error('LESSON_MISSING_TASK_ID');
  if (firstFailJson.taskId !== boundTaskId || fixPassJson.taskId !== boundTaskId) {
    throw new Error(`LESSON_TASK_ID_MISMATCH:expected=${boundTaskId},firstFail=${firstFailJson.taskId},fixPass=${fixPassJson.taskId}`);
  }
  if (
    firstFailJson.ok !== false ||
    typeof firstFailJson.exitCode !== 'number' ||
    !Number.isInteger(firstFailJson.exitCode) ||
    firstFailJson.exitCode === 0 ||
    !Array.isArray(firstFailJson.command) ||
    firstFailJson.command.length === 0 ||
    typeof firstFailJson.capturedAt !== 'string' ||
    !firstFailJson.capturedAt.trim()
  ) {
    throw new Error('LESSON_INVALID_FIRST_FAILURE_NOT_RED');
  }
  if (
    fixPassJson.ok !== true ||
    fixPassJson.exitCode !== 0 ||
    fixPassJson.validForCurrentContract === false ||
    fixPassJson.supersededByContractRevision ||
    fixPassJson.firstFailureStillPreserved !== true ||
    !fixPassJson.frozenFiles ||
    typeof fixPassJson.frozenFiles !== 'object'
  ) {
    throw new Error('LESSON_INVALID_FIX_PASS_EVIDENCE');
  }
  if (fixPassJson.testSummary) {
    if (
      fixPassJson.testSummary.skipCount > 0 ||
      fixPassJson.testSummary.todoCount > 0 ||
      (fixPassJson.testSummary.isTestRunner && fixPassJson.testSummary.realPassedCount <= 0)
    ) {
      throw new Error('LESSON_FIX_PASS_CONTAINS_SKIP_OR_ZERO_PASS');
    }
  }

  const frozenCheck = verifyFrozenCandidateUnchanged(root);
  if (!frozenCheck.ok) {
    throw new Error(`LESSON_SOURCE_DRIFTED_AFTER_VERIFY:${frozenCheck.drifted.join(',') || frozenCheck.code}`);
  }
  const currentProjectHashes = collectProjectSourceHashes(root);
  const fixPassDrift = diffHashMaps(fixPassJson.frozenFiles, currentProjectHashes);
  if (fixPassDrift.drifted.length > 0) {
    throw new Error(`LESSON_SOURCE_DRIFTED_AFTER_VERIFY:${fixPassDrift.drifted.join(',')}`);
  }
  const frozenRegHash = fixPassJson.frozenFiles?.[reg.rel];
  const curRegHash = sha256File(reg.abs);
  if (!frozenRegHash || frozenRegHash !== curRegHash) {
    throw new Error(`LESSON_REGRESSION_NOT_IN_FROZEN_PASS:${reg.rel}`);
  }

  const requiredTargetCases =
    Array.isArray(firstFailJson.failedTestFiles) &&
    firstFailJson.failedTestFiles.includes(reg.rel) &&
    Array.isArray(firstFailJson.failedCaseNames)
      ? firstFailJson.failedCaseNames
      : [];

  const execProof = executeAndVerifyRegressionTest(
    root,
    reg.rel,
    regressionVerifyCmd,
    regressionVerifyArgs,
    requiredTargetCases,
  );

  const counterfactualReintroduction = verifyCounterfactualReintroductionInSandbox(
    root,
    reg.rel,
    reg.abs,
    firstFailJson.sourceSnapshot,
    regressionVerifyCmd,
    regressionVerifyArgs,
  );

  const indexPath = join(root, '.audit', 'lessons-regression-index.json');
  const list = existsSync(indexPath) ? JSON.parse(readFileSync(indexPath, 'utf8')) : [];
  const item = {
    taskId: boundTaskId,
    defectId,
    active: true,
    recordedAt: new Date().toISOString(),
    symptom: scrubText(symptom),
    rootCause: scrubText(rootCause),
    regressionTestRelPath: reg.rel,
    regressionTestSha256: curRegHash,
    ...(regressionVerifyCmd ? { regressionVerifyCmd } : {}),
    ...(Array.isArray(regressionVerifyArgs) && regressionVerifyArgs.length ? { regressionVerifyArgs } : {}),
    requiredCases: execProof.passedCases,
    regressionExecution: execProof,
    counterfactualReintroduction,
    firstFailureEvidenceRelPath: ff.rel,
    firstFailureEvidenceSha256: sha256File(ff.abs),
    fixPassEvidenceRelPath: fp.rel,
    fixPassEvidenceSha256: sha256File(fp.abs),
  };
  list.push(item);
  atomicWriteJson(indexPath, list);
  return { ok: true, indexPath, totalLessons: list.length, item };
}

const ENGINE_INTERNAL_AUDIT_FILE_RE =
  /^(?:contract|verify-latest|verify-pass|verify-unexecuted|debug-verify|first-failure|first-requirement-failure|first-entrypoint-failure|entrypoint-evidence|requirement-evidence|delivery-qualified|gap-report|rework-feedback|premise-check|frozen-manifest|lessons-index|lessons-regression-index|regression-gate|qa-audit)(?:-.+)?\.json$/i;
const QA_REPORT_FILENAME_RE =
  /^(?:verify-.+-evidence|.*(?:qa|e2e|robot|monkey|chaos|acceptance).*report.*|runtime-verify-.*|qa-evidence-.*)\.json$/i;
const QA_POSITIVE_TELEMETRY_KEY_RE =
  /^(?:totalObserved|totalBackendReqs|totalBackendRequests|totalRequests|totalReqs|observedRequests|observedReqs|observedEvents|capturedRequests|capturedEvents|matchedEvents|networkEvents|totalNetworkRequests|requestsObserved|backendRequestsTotal|httpRequestsObserved|wsMessagesObserved|telemetryCount)$/i;
const QA_NEGATIVE_NET_KEY_RE =
  /^(?:maxRequests|forbiddenRequests|forbiddenReqs|forbiddenEndpointReqs|prohibitedRequests|prohibitedReqs|blockedRequests|blockedReqs|restPollCount|restPolls|leakedRequests|leakedReqs|stormRequests|unexpectedRequests|unauthorizedRequests|redundantRequests|duplicateRequests|pollCount|rateLimit429Count)$/i;
const QA_UNRESOLVED_RATIO_KEY_RE = /^(?:unresolvedRatio|unparsedRatio|parseErrorRatio|droppedRatio)$/i;
const QA_UNRESOLVED_COUNT_KEY_RE = /^(?:unresolvedCount|unparsedCount|parseErrorCount|droppedCount)$/i;
const QA_RESOLVED_COUNT_KEY_RE = /^(?:resolvedCount|parsedCount|matchedCount|validCount)$/i;
const QA_NET_SEMANTIC_TEXT_RE =
  /(?:network|http|api|rest|fetch|xhr|backend|request|req\b|reqs\b|poll|storm|forbidden|leak|rate.?limit|网络|接口|请求|轮询|风暴|禁连|偷连)/i;
const QA_NEGATIVE_EVENT_HAD_HAS_RE =
  /^(?:had|has)(?:Error|Errors|Fail|Failure|Failures|Crash|Crashes|Exception|Exceptions|Leak|Leaks|Timeout|Timeouts|Warn|Warning|Warnings|Conflict|Conflicts|Drift|Drifts|Alert|Alerts|Defect|Defects|Bug|Bugs|Stall|Stalls|Retry|Retries|Fallback|Fallbacks|Overflow|Dropped|Reject|Rejected|Violation|Violations|Blank|Empty|NaN|Null|Undefined|Duplicate|Duplicates|Loop|Storm|Block|Blocked)/i;
const QA_PRECONDITION_ZERO_COUNT_KEY_RE =
  /^(?:targetFoundCount|foundCount|matchedTargets|matchedTargetCount|testedCount|executedCount|executedSteps|verifiedCount|assertedCount|candidatesFound)$/i;
const QA_NEGATIVE_COUNT_LABEL_RE =
  /(?:error|fail|warn|leak|skip|poll|forbidden|violation|crash|timeout|retry|conflict|drift|alert|defect|bug|duplicate|storm|blocked|unresolved|dropped)/i;
const QA_CONTINUOUS_ACTION_TEXT_RE =
  /(?:pan|drag|scroll|swipe|continuous|stress|soak|poll|loop|burst|rapid|flick|拖拽|连拖|翻页|滚动|轮询|长按|压测|狂切)/i;
const QA_TRACE_ARRAY_KEY_RE =
  /^(?:perStep|perPan|samples|frames|trace|iterationsLog|stepLogs|panLogs|history|timeline|series|records)$/i;
const QA_RANGE_STRING_RE = /^\s*\d+(?:\.\d+)?\s*[~～\-–—]\s*\d+(?:\.\d+)?(?:\s*[a-zA-Z%]+)?\s*$/;
const QA_RANGE_META_KEY_RE =
  /^(?:id|taskId|version|date|time|timestamp|createdAt|updatedAt|recordedAt|startedAt|finishedAt|commit|sha|hash|iso|month|year|build|platform|os|arch|nodeVersion)$/i;
const QA_RANGE_METRIC_KEY_RE =
  /(?:range|bars|span|count|ms|latency|fps|size|offset|earliest|window|value|metric|duration|delta|pan|step|scroll|drag|load)/i;
const QA_SNAP_DIFF_KEYS = [
  'earliest', 'earliestTime', 'firstTime', 'startTime', 'oldestTime', 'minTime',
  'barCount', 'bars', 'loadedCount', 'totalBars', 'scrollLeft', 'scrollTop',
  'offset', 'cursor', 'page', 'viewportStart', 'visibleRange',
];
const QA_DELTA_KEYS = ['delta', 'deltaX', 'deltaY', 'deltaBars', 'newBars', 'addedBars', 'shift', 'offsetDelta'];
const QA_PROGRESS_BOOL_KEYS = ['advanced', 'moved', 'changed', 'progressed', 'loadedMore'];
const QA_STALL_BOOL_KEYS = ['stalled', 'noChange', 'frozen'];
const QA_WINDOW_ACTUAL_KEYS = ['sampleWindowMs', 'observeWindowMs', 'waitWindowMs', 'pollWindowMs', 'captureWindowMs', 'totalWaitMs'];
const QA_WINDOW_REQUIRED_KEYS = ['expectedDelayMs', 'debounceMs', 'maskDelayMs', 'loadingDelayMs', 'minWindowMs', 'requiredWindowMs', 'uiDelayMs'];
const QA_PASS_STATUS_RE = /^(?:pass|passed|ok|success|succeeded|green)$/i;
const QA_FAIL_OR_SKIP_STATUS_RE = /^(?:fail|failed|error|errored|skip|skipped|blocked|unverified|warn|warning|pending|aborted|red)$/i;
const SCRIPT_PRECONDITION_VAR_RE =
  /^(?:(?:had|has)[A-Z_][A-Za-z0-9_]*|found[A-Z0-9_]?[A-Za-z0-9_]*|targetFound|elementFound|isPresent|isVisible|targetPresent|targetExists|btn|button|targetBtn|el|element|locator|selector|panel|dialog|modal|trigger|control)$/i;
const SCRIPT_NET_NEG_VAR_RE =
  /(?:forbiddenReq\w*|prohibitedReq\w*|blockedReq\w*|leakedReq\w*|restPoll\w*|pollCount\w*|stormReq\w*|unexpectedReq\w*|unauthorizedReq\w*|redundantReq\w*|duplicateReq\w*|rateLimit429\w*|extraReq\w*|spuriousReq\w*|backendPoll\w*|apiPoll\w*|httpPoll\w*|netReq\w*|restReq\w*|reqCount\w*|requestCount\w*|requests\.length)/i;
const SCRIPT_NET_POS_VAR_RE =
  /(?:totalObserved|totalBackendReq\w*|totalReq\w*|observedReq\w*|observedEvent\w*|capturedReq\w*|capturedEvent\w*|matchedEvent\w*|networkEvent\w*|totalNetworkReq\w*|requestsObserved|backendRequestsTotal|httpRequestsObserved|wsMessagesObserved|telemetryCount|allRequests\.length|captured\.length|observed\.length|networkLogs\.length)/i;
const SCRIPT_ASYNC_SAMPLING_CTX_RE =
  /\b(?:sleep|wait|delay|setTimeout|poll|sample|sampling|mask|loading|debounce|overlay|spinner|toast|observe|frame|tick|raf|requestAnimationFrame|waitForTimeout|waitForSelector)\b/i;
const SCRIPT_VERIFY_FILE_RE = /^(?:verify-.*|.*(?:robot|e2e|qa-gate|acceptance).*)\.(?:mjs|js|cjs|ts)$/i;
const JS_PREV_REGEX_KEYWORDS = new Set([
  'return', 'case', 'throw', 'in', 'of', 'typeof', 'void', 'delete', 'new', 'else', 'do', 'yield', 'await',
]);

export const CLI_SKIP_FILTER_RE =
  /(?:^|\s)(?:--?skip(?:-(?:tests?|unit-tests?|e2e))?(?:=|\s|$)|--test-skip-pattern(?:=|\s|$)|--test(?:Path|File)?IgnorePatterns?(?:=|\s|$)|--ignore(?:=|\s|$)|--deselect(?:=|\s|$)|--exclude-tests?(?:=|\s|$)|-x(?:\s+|=)(?::[\w:-]+:)?(?:test(?![/\\])[\w-]*|connected[\w-]*AndroidTest|check[\w-]*|lint[\w-]*)(?:\s|$)|-k(?:\s+|=)(?:["'][^"']*\bnot\b[^"']*["']|not\b))/i;

export const RUNTIME_PROBE_CMD_RE =
  /(?:\b(?:full[-_]?accept|accept[-_]?robot|e2e[-_]?robot|verify[:_-]accept|verify[:_-]full|ui[-_]?probe|chaos[-_]?monkey|playwright|cypress|puppeteer|webdriverio|wdio|appium|detox|maestro|tauri-driver|winappdriver|pywinauto|uiautomation|xdotool)\b|(?:^|[\s/\\:._-])(?:e2e|robot)(?:[\s/\\:._-]|$)|\badb\b(?:\s+-s\s+\S+)?\s+(?:shell|install|exec-out|forward|reverse|logcat|dumpsys|uiautomator|am\s+instrument)\b|\bgradlew?(?:\.bat)?\b[^\n]*\b(?::[\w:-]+:)?connected[A-Za-z0-9_]*AndroidTest\b|\bflutter\s+(?:drive|test\s+integration_test)\b|(?:^|[\s/\\"'`])verify-(?!unit\b|lint\b|fmt\b|format\b|typecheck\b|static\b|syntax\b)[a-z0-9][a-z0-9_-]*(?:\.(?:mjs|js|cjs|ts|py|sh|ps1|bat|cmd))?(?:[\s"'`]|$)|\b(?:curl|Invoke-RestMethod|Invoke-WebRequest)\b[^\n]*(?:https?:\/\/|localhost|127\.0\.0\.1))/i;

export const STATIC_OR_UNIT_CMD_RE =
  /(?:^\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*(?:(?:npx|bunx|(?:npm|pnpm|yarn|bun)\s+(?:exec|dlx|x))\s+(?:--\s+)?)?(?:cargo\s+(?:test|nextest|check|clippy|fmt|doc)\b|(?:\.[\\/])?gradlew?(?:\.bat)?\b[^\n]*\b(?::[\w:-]+:)?(?:test[A-Za-z0-9_]*UnitTest|testDebug|testRelease|check|lint[A-Za-z0-9_]*|ktlint[A-Za-z0-9_]*|detekt|compile[A-Za-z0-9_]*|assemble[A-Za-z0-9_]*)\b|(?:npm|pnpm|yarn|bun)\s+(?:(?:run\s+)?(?:test(?::unit|:ci)?|unit|lint|typecheck|check|format|fmt|compile))(?:\s|$)|node(?:\.exe)?\s+(?:[^\n]*\s)?(?:--test|-e|--eval)\b|(?:vitest|jest|mocha|ava|tap|tsc|eslint|biome|oxlint|prettier|ruff|mypy|pyright|flake8|pylint|ktlint|detekt|rustfmt|shellcheck)\b|go\s+(?:test|vet|fmt)\b|flutter\s+(?:analyze|test)\b|python3?\s+(?:-m\s+(?:unittest|py_compile|compileall|flake8|mypy|ruff|pytest)|-c)\b|pytest\b|(?:pwsh|powershell)(?:\.exe)?\s+(?:[^\n]*\s)?-(?:c|Command)\b|(?:dotnet\s+test|mvn\s+test|phpunit|rspec)\b))/i;

const EXPLICIT_RUNTIME_OVERRIDE_CMD_RE =
  /^\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*(?:flutter\s+(?:drive|test\s+integration_test)\b|(?:\.[\\/])?gradlew?(?:\.bat)?\b[^\n]*\b(?::[\w:-]+:)?connected[A-Za-z0-9_]*AndroidTest\b|(?:python3?\s+-m\s+)?pytest\b[^\n]*(?:e2e|robot|accept|ui[-_]?probe))/i;

const INLINE_EVAL_CMD_RE =
  /\b(?:node(?:\.exe)?\s+(?:-e|--eval)\b|python3?\s+-c\b|(?:pwsh|powershell)(?:\.exe)?\s+(?:[^\n]*\s)?-(?:c|Command)\b)/i;

const NOOP_SHELL_CMD_RE =
  /^\s*(?:echo|printf|true|false|exit|noop|write-host|cmd\s+\/c\s+echo)\b/i;

const STATIC_OR_UNIT_STEP_NAME_RE =
  /(?:^|[\s:_-])(?:cargo\s*(?:fmt|clippy|check|test|nextest)|gradlew?\s*[^\n]*test\w*unittest|testdebugunittest|testreleaseunittest|unit[\s_-]*tests?|unittest|vitest|jest|mocha|pytest|node\s+--test|eslint|biome|ruff|mypy|flake8|ktlint|detekt|clippy|rustfmt|typecheck|tsc|lint|fmt|format|static[\s_-]*check|compile|test_[a-z0-9_]+|单元测试|静态检查|类型检查|代码格式)(?:[\s:_-]|$)/i;

const RUNTIME_STEP_NAME_HINT_RE =
  /(?:e2e|robot|full[-_]?accept|runtime|ui[-_]?probe|adb|device|emulator|window|viewport|render|launch|smoke|drag|pan|scroll|click|tap|swipe|ipc|http|ws|真机|实测|界面|启动)/i;

const PLACEHOLDER_EVIDENCE_VAL_RE =
  /^(?:none|null|nil|n\/a|na|unknown|undefined|mock|fake|dummy|stub|placeholder|todo|tbd|skipped|-|0)$/i;

const REAL_RUNTIME_PLATFORM_RE =
  /^(?:desktop|windows-desktop|win32|macos|linux|android|ios|web|server|full-accept(?:-[a-z0-9_-]+)?)$/i;

const RUNTIME_EVIDENCE_STR_KEYS = new Set([
  'adbDevice', 'adbSerial', 'deviceId', 'deviceSerial', 'androidDevice', 'emulatorId', 'emulatorSerial',
  'windowTitle', 'windowHandle', 'hwnd', 'processName', 'appBinary', 'apkPath',
  'endpoint', 'baseUrl', 'ipcChannel', 'screenshotPath', 'logcatPath', 'tracePath',
]);

const RUNTIME_EVIDENCE_NUM_KEYS = new Set([
  'pid', 'cliInvocations', 'realSubprocessesExecuted', 'httpChecks', 'ipcChecks', 'ipcCalls',
  'uiEvents', 'framesRendered', 'renderedFrames', 'totalFrames', 'screenshotsCaptured', 'actionsExecuted',
  'windowsInspected', 'devicesVerified', 'processesSpawned', 'totalBackendReqs', 'totalBackendRequests',
  'totalRequests', 'requestCount', 'wsFrames', 'wsMessagesObserved', 'totalObserved', 'observedRequests',
]);

const RUNTIME_EVIDENCE_BOOL_KEYS = new Set([
  'sandboxVerified', 'realAppLaunched', 'realDeviceVerified', 'windowRendered',
  'processAlive', 'adbConnected', 'uiTreeCaptured', 'e2eExecuted',
]);

const RUNTIME_TELEMETRY_POS_KEYS = new Set([
  'totalBackendReqs', 'totalBackendRequests', 'totalRequests', 'requestCount',
  'totalObserved', 'observedRequests', 'wsFrames', 'wsMessagesObserved',
  'ipcCalls', 'uiEvents', 'httpChecks', 'networkEvents', 'capturedRequests', 'capturedEvents',
]);

const ANDROID_STRICT_DEVICE_KEYS = new Set([
  'adbSerial', 'adbDevice', 'deviceSerial', 'androidDevice', 'emulatorId', 'emulatorSerial',
]);

const ANDROID_DEVICE_ID_KEYS = new Set([
  'adbSerial', 'adbDevice', 'deviceId', 'deviceSerial', 'androidDevice', 'emulatorId', 'emulatorSerial',
]);

const POSITIVE_VIEWPORT_GFX_NUM_KEYS = new Set([
  'filledRatio', 'fps', 'frameTimeP95Ms', 'renderMs', 'renderedFrames', 'totalFrames', 'drawCalls',
]);

const TRACE_RUNTIME_METRIC_KEYS = new Set([
  'backendReqs', 'totalBackendReqs', 'ipcCalls', 'wsFrames', 'httpChecks', 'networkEvents',
  'renderedFrames', 'totalFrames', 'filledRatio', 'leftBlankRatio', 'frameTimeP95Ms',
  'frameMs', 'fps', 'renderMs', 'viewportWidth', 'viewportHeight', 'pixelDiff',
  'scrollX', 'scrollY', 'scrollLeft', 'scrollTop', 'bars', 'barCount', 'earliest',
  'deltaBars', 'advanced', 'adbSerial', 'adbDevice', 'deviceId',
]);

function formatCommandTokensForClassify(cmd, args = []) {
  const parts = [cmd, ...(Array.isArray(args) ? args : [])]
    .map((p) => String(p ?? '').trim())
    .filter(Boolean)
    .map((p) => (/\s/.test(p) && !/^["'].*["']$/.test(p) ? `"${p}"` : p));
  return parts.join(' ');
}

function detectCliSkipFilter(cmdOrParts) {
  const cmdStr = Array.isArray(cmdOrParts)
    ? formatCommandTokensForClassify(cmdOrParts[0] || '', cmdOrParts.slice(1))
    : String(cmdOrParts || '').trim();
  if (!cmdStr) return null;
  const m = CLI_SKIP_FILTER_RE.exec(cmdStr);
  if (!m) return null;
  return { matched: m[0].trim(), command: cmdStr };
}

function splitCompoundCommandSegments(cmdText) {
  const s = String(cmdText || '').trim();
  if (!s) return [];
  const segs = [];
  let cur = '';
  let quote = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote) {
      cur += ch;
      if (ch === '\\' && quote === '"' && i + 1 < s.length) {
        cur += s[++i];
      } else if (ch === quote) {
        quote = '';
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    if ((ch === '&' && s[i + 1] === '&') || (ch === '|' && s[i + 1] === '|')) {
      if (cur.trim()) segs.push(cur.trim());
      cur = '';
      i++;
      continue;
    }
    if (ch === ';' || ch === '\n') {
      if (cur.trim()) segs.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) segs.push(cur.trim());
  return segs;
}

function classifySingleCommandSegment(seg) {
  const s = String(seg || '').trim();
  if (!s) return 'OTHER';
  if (INLINE_EVAL_CMD_RE.test(s)) return 'STATIC_OR_UNIT';
  if (EXPLICIT_RUNTIME_OVERRIDE_CMD_RE.test(s)) return 'RUNTIME_PROBE';
  if (STATIC_OR_UNIT_CMD_RE.test(s)) return 'STATIC_OR_UNIT';
  if (RUNTIME_PROBE_CMD_RE.test(s)) return 'RUNTIME_PROBE';
  return 'OTHER';
}

export function classifyAcceptanceCommand(cmdText) {
  const segs = splitCompoundCommandSegments(cmdText);
  if (segs.length === 0) return 'OTHER';
  const kinds = segs.map(classifySingleCommandSegment);
  if (kinds.includes('RUNTIME_PROBE')) return 'RUNTIME_PROBE';
  if (kinds.every((k) => k === 'STATIC_OR_UNIT')) return 'STATIC_OR_UNIT';
  return 'OTHER';
}

function isNonPlaceholderString(v) {
  if (typeof v !== 'string') return false;
  const trimmed = v.trim();
  return Boolean(trimmed) && !PLACEHOLDER_EVIDENCE_VAL_RE.test(trimmed);
}

function hasPositiveGfxStatsPayload(val) {
  if (isPlainObject(val)) {
    for (const [k, v] of Object.entries(val)) {
      if (typeof v === 'number' && Number.isFinite(v) && v > 0 && /^(?:totalFrames|renderedFrames|fps|frameTimeP95Ms|p95Ms|p90Ms|p50Ms|avgFrameMs|renderMs|drawCalls)$/i.test(k)) {
        return true;
      }
    }
    return false;
  }
  if (Array.isArray(val)) return val.some((item) => hasPositiveGfxStatsPayload(item));
  if (isNonPlaceholderString(val)) {
    return /(?:total\s+frames\s+rendered:\s*[1-9]\d*|fps[:=\s]+[1-9]|p95[:=\s]+[1-9])/i.test(val);
  }
  return false;
}

function hasPositiveViewportOrGfxMetric(node) {
  if (!isPlainObject(node)) return false;
  for (const [k, v] of Object.entries(node)) {
    if (POSITIVE_VIEWPORT_GFX_NUM_KEYS.has(k) && typeof v === 'number' && Number.isFinite(v) && v > 0) {
      return true;
    }
    if ((k === 'gfxinfo' || k === 'framestats') && hasPositiveGfxStatsPayload(v)) {
      return true;
    }
  }
  return false;
}

function hasPositiveRuntimeEvidenceObject(obj) {
  if (!isPlainObject(obj)) return false;
  for (const [k, v] of Object.entries(obj)) {
    if (RUNTIME_EVIDENCE_STR_KEYS.has(k) && isNonPlaceholderString(v)) return true;
    if (RUNTIME_EVIDENCE_NUM_KEYS.has(k) && typeof v === 'number' && Number.isFinite(v) && v > 0) return true;
    if (RUNTIME_EVIDENCE_BOOL_KEYS.has(k) && v === true) return true;
    if (Array.isArray(v) && v.length > 0 && /^(?:windows|screenshots|devices|httpChecks|ipcChecks|subprocesses|processes|probes)$/i.test(k)) {
      if (v.some((item) => (typeof item === 'string' ? isNonPlaceholderString(item) : isPlainObject(item) && Object.keys(item).length > 0))) {
        return true;
      }
    }
  }
  return false;
}

function extractCommandStringsFromNode(node, location) {
  const out = [];
  if (!isPlainObject(node)) return out;
  const extraArgs = Array.isArray(node.args)
    ? node.args
    : Array.isArray(node.verifyArgs)
      ? node.verifyArgs
      : [];
  for (const key of ['command', 'cmd', 'execCommand', 'verifyCommand']) {
    const val = node[key];
    if (typeof val === 'string' && val.trim()) {
      const full = extraArgs.length > 0 ? formatCommandTokensForClassify(val, extraArgs) : val.trim();
      out.push({ location: `${location}.${key}`, command: full });
    } else if (Array.isArray(val) && val.length > 0 && val.every((x) => typeof x === 'string')) {
      const full = formatCommandTokensForClassify(val[0], [...val.slice(1), ...extraArgs]);
      if (full) out.push({ location: `${location}.${key}`, command: full });
    }
  }
  if (Array.isArray(node.commands)) {
    for (let i = 0; i < node.commands.length; i++) {
      const item = node.commands[i];
      if (typeof item === 'string' && item.trim()) {
        out.push({ location: `${location}.commands[${i}]`, command: item.trim() });
      }
    }
  } else if (typeof node.commands === 'string' && node.commands.trim()) {
    out.push({ location: `${location}.commands`, command: node.commands.trim() });
  }
  return out;
}

function isStaticOrUnitStepNode(step) {
  if (!isPlainObject(step)) return false;
  const cmds = extractCommandStringsFromNode(step, 'step');
  if (cmds.length > 0) {
    const kinds = cmds.map((c) => classifyAcceptanceCommand(c.command));
    if (kinds.includes('RUNTIME_PROBE')) return false;
    if (kinds.every((k) => k === 'STATIC_OR_UNIT')) return true;
  }
  const desc = getNodeDescriptorText(step);
  if (!desc) return false;
  if (RUNTIME_STEP_NAME_HINT_RE.test(desc)) return false;
  return STATIC_OR_UNIT_STEP_NAME_RE.test(desc);
}

function hasRealRuntimeTraceSamples(arr, parentNode) {
  if (!Array.isArray(arr) || arr.length === 0) return false;
  if (parentNode && isStaticOrUnitStepNode(parentNode)) return false;
  for (const item of arr) {
    if (!isPlainObject(item)) continue;
    if (isStaticOrUnitStepNode(item)) continue;
    if (typeof item.x === 'number' && Number.isFinite(item.x) && typeof item.y === 'number' && Number.isFinite(item.y)) {
      return true;
    }
    for (const [k, v] of Object.entries(item)) {
      if (!TRACE_RUNTIME_METRIC_KEYS.has(k)) continue;
      if (typeof v === 'number' && Number.isFinite(v)) {
        if (k === 'filledRatio' || k === 'fps' || k === 'frameTimeP95Ms' || k === 'renderMs' || k === 'renderedFrames' || k === 'totalFrames' || k === 'backendReqs' || k === 'totalBackendReqs' || k === 'ipcCalls' || k === 'wsFrames' || k === 'httpChecks' || k === 'networkEvents' || k === 'viewportWidth' || k === 'viewportHeight') {
          if (v > 0) return true;
        } else {
          return true;
        }
      }
      if (typeof v === 'boolean' && k === 'advanced') return true;
      if ((k === 'adbSerial' || k === 'adbDevice' || k === 'deviceId') && isNonPlaceholderString(v)) return true;
    }
  }
  return false;
}

function isQaReportExplicitlyFailed(doc) {
  return (
    isPlainObject(doc) &&
    (doc.ok === false ||
      doc.passed === false ||
      ['status', 'result', 'verdict', 'state'].some(
        (k) => typeof doc[k] === 'string' && QA_FAIL_OR_SKIP_STATUS_RE.test(doc[k].trim()),
      ))
  );
}

function collectReportStepNodes(doc) {
  if (!isPlainObject(doc)) return [];
  const items = [];
  for (const key of ['steps', 'cases', 'checks', 'suites']) {
    if (Array.isArray(doc[key])) {
      for (const el of doc[key]) {
        if (isPlainObject(el)) items.push(el);
      }
    }
  }
  return items;
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function pickFirstFiniteNumber(obj, keys) {
  if (!isPlainObject(obj)) return null;
  for (const k of keys) {
    if (typeof obj[k] === 'number' && Number.isFinite(obj[k])) return obj[k];
  }
  return null;
}

function summarizeViolationsByCode(violations) {
  const summary = {};
  for (const v of violations) {
    summary[v.code] = (summary[v.code] || 0) + 1;
  }
  return summary;
}

function normalizePathKey(p) {
  const abs = resolve(p);
  return process.platform === 'win32' ? abs.toLowerCase() : abs;
}

export function discoverProjectQaReports(projectDir, extraAuditDir = '') {
  const dirs = [];
  const seenDirs = new Set();
  const pushDir = (d) => {
    if (!d) return;
    const abs = resolve(d);
    const key = normalizePathKey(abs);
    if (seenDirs.has(key) || !existsSync(abs)) return;
    seenDirs.add(key);
    dirs.push(abs);
  };
  if (projectDir) pushDir(join(resolve(projectDir), '.audit'));
  if (extraAuditDir) pushDir(extraAuditDir);

  const found = [];
  const seenFiles = new Set();
  const walk = (dir, depth) => {
    if (depth > 2) return;
    let entries = [];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      const name = ent.name;
      const full = join(dir, name);
      let lst;
      try {
        lst = lstatSync(full);
      } catch {
        continue;
      }
      if (lst.isSymbolicLink()) continue;
      if (lst.isDirectory()) {
        if (name === 'checkpoints' || name === 'node_modules' || /^isolated-/i.test(name)) continue;
        if (depth < 2) walk(full, depth + 1);
        continue;
      }
      if (!lst.isFile()) continue;
      if (ENGINE_INTERNAL_AUDIT_FILE_RE.test(name)) continue;
      if (!QA_REPORT_FILENAME_RE.test(name)) continue;
      const key = normalizePathKey(full);
      if (!seenFiles.has(key)) {
        seenFiles.add(key);
        found.push(full);
      }
    }
  };
  for (const d of dirs) walk(d, 0);
  found.sort();
  return found;
}

function extractNodeTelemetry(node, maxDepth = 0) {
  const out = { hasPositiveField: false, maxPositiveCount: -1, positiveFields: [] };
  if (!isPlainObject(node)) return out;
  const visit = (obj, depth) => {
    if (!isPlainObject(obj)) return;
    for (const [k, v] of Object.entries(obj)) {
      if (QA_POSITIVE_TELEMETRY_KEY_RE.test(k) && typeof v === 'number' && Number.isFinite(v)) {
        out.hasPositiveField = true;
        if (v > out.maxPositiveCount) out.maxPositiveCount = v;
        out.positiveFields.push({ key: k, value: v });
      } else if (depth < maxDepth && isPlainObject(v) && /^(?:telemetry|network|metrics|summary|networkTelemetry|probe|stats)$/i.test(k)) {
        visit(v, depth + 1);
      }
    }
  };
  visit(node, 0);
  return out;
}

function resolveNodeClaimedPass(node, inheritedPass) {
  if (!isPlainObject(node)) return false;
  if (node.ok === false || node.passed === false) return false;
  for (const k of ['status', 'result', 'verdict', 'state']) {
    if (typeof node[k] === 'string' && QA_FAIL_OR_SKIP_STATUS_RE.test(node[k].trim())) return false;
  }
  if (node.ok === true || node.passed === true) return true;
  for (const k of ['status', 'result', 'verdict', 'state']) {
    if (typeof node[k] === 'string' && QA_PASS_STATUS_RE.test(node[k].trim())) return true;
  }
  return Boolean(inheritedPass);
}

function getNodeDescriptorText(node) {
  if (!isPlainObject(node)) return '';
  const parts = [];
  for (const k of ['name', 'title', 'action', 'step', 'check', 'assertion', 'label', 'desc', 'description', 'scenario', 'mode', 'kind', 'type', 'id', 'metric']) {
    if (typeof node[k] === 'string' && node[k].trim()) parts.push(node[k].trim());
  }
  return parts.join(' ');
}

function isRangeLiteralValue(key, val) {
  if (typeof val !== 'string' || QA_RANGE_META_KEY_RE.test(key)) return false;
  if (!QA_RANGE_STRING_RE.test(val)) return false;
  if (/[~～–—]/.test(val)) return true;
  if (QA_RANGE_METRIC_KEY_RE.test(key)) return true;
  const m = /^\s*(\d+)\s*-\s*(\d+)\s*$/.exec(val);
  if (m && Number(m[1]) >= 1900 && Number(m[1]) <= 2100 && Number(m[2]) >= 1 && Number(m[2]) <= 12) return false;
  return /[a-zA-Z%]\s*$/.test(val);
}

function hasMinMaxAggregatePair(node) {
  const mins = new Set();
  const maxs = new Set();
  for (const [k, v] of Object.entries(node)) {
    if (typeof v !== 'number' || !Number.isFinite(v)) continue;
    const minM = /^min([A-Z_][A-Za-z0-9_]*)$/.exec(k);
    if (minM) mins.add(minM[1].toLowerCase());
    const maxM = /^max([A-Z_][A-Za-z0-9_]*)$/.exec(k);
    if (maxM) maxs.add(maxM[1].toLowerCase());
  }
  for (const m of mins) {
    if (maxs.has(m)) return true;
  }
  return false;
}

function detectNegativeNetworkAssertion(node) {
  const negativeKeys = [];
  for (const [k, v] of Object.entries(node)) {
    if (!QA_NEGATIVE_NET_KEY_RE.test(k)) continue;
    if (typeof v === 'number' && Number.isFinite(v) && v >= 0) {
      negativeKeys.push(`${k}=${v}`);
    } else if (
      isPlainObject(v) &&
      (typeof v.max === 'number' || typeof v.limit === 'number' || typeof v.expected === 'number' || typeof v.actual === 'number' || typeof v.observed === 'number')
    ) {
      negativeKeys.push(k);
    }
  }
  if (negativeKeys.length > 0) return negativeKeys;

  const desc = getNodeDescriptorText(node);
  if (!desc || !QA_NET_SEMANTIC_TEXT_RE.test(desc)) return [];
  const op = typeof node.operator === 'string' ? node.operator.trim().toLowerCase() : '';
  if (/^(?:>|>=|gt|gte|!=|!==)$/.test(op)) return [];
  const hasBoundField =
    node.expected === 0 ||
    typeof node.limit === 'number' ||
    typeof node.max === 'number' ||
    typeof node.lte === 'number' ||
    (/^(?:<=|<|lte|lt|===|==|eq)$/.test(op) && typeof node.expected === 'number' && node.expected >= 0);
  const hasBoundText = /(?:<=|<|===?\s*0|不超过|为\s*0|零请求|无偷连|无轮询|禁止请求)/i.test(desc);
  if (hasBoundField || hasBoundText) return [`semantic:${desc.slice(0, 60)}`];
  return [];
}

function findTraceArrayOnNode(node) {
  for (const [k, v] of Object.entries(node)) {
    if (QA_TRACE_ARRAY_KEY_RE.test(k) && Array.isArray(v)) {
      return { key: k, arr: v };
    }
  }
  for (const subKey of ['result', 'data', 'details']) {
    if (isPlainObject(node[subKey])) {
      for (const [k, v] of Object.entries(node[subKey])) {
        if (QA_TRACE_ARRAY_KEY_RE.test(k) && Array.isArray(v)) {
          return { key: `${subKey}.${k}`, arr: v };
        }
      }
    }
  }
  return null;
}

function auditTraceSequence({ arr, parentNode, source, location, cfg, pushViolation }) {
  if (!Array.isArray(arr) || arr.length === 0) return;
  if (!arr.every((it) => isPlainObject(it))) return;

  const minBaseline =
    typeof parentNode?.minBarsBaseline === 'number' && Number.isFinite(parentNode.minBarsBaseline)
      ? parentNode.minBarsBaseline
      : cfg.minBarsBaseline;
  const planned = pickFirstFiniteNumber(parentNode, ['plannedPans', 'expectedSteps', 'totalPans', 'dragCount', 'scrollCount']);
  const allowShortHistory = parentNode?.expectedShortHistory === true;

  let earlyUnderfillHit = false;
  for (let i = 0; i < arr.length; i++) {
    const it = arr[i];
    if (it.underfilled === true || it.partialPage === true || it.truncatedEarly === true) {
      earlyUnderfillHit = true;
      pushViolation({
        code: 'STALLED_OR_TAIL_DEAD',
        subcode: 'EARLY_UNDERFILL_BOUNDARY',
        source,
        location: `${location}[${i}]`,
        message: `轨迹第 ${i + 1} 步出现欠充或过早截断标记`,
        fixHint: '核查分页/拉取逻辑与首屏初始化条数，严禁将欠充截断记为通过',
        evidence: { index: i, underfilled: it.underfilled, partialPage: it.partialPage, truncatedEarly: it.truncatedEarly },
      });
      break;
    }
    const atBoundary = it.reachedStart === true || it.reachedEnd === true || it.atBoundary === true;
    if (atBoundary && !allowShortHistory && it.expectedShortHistory !== true) {
      const loaded = pickFirstFiniteNumber(it, ['bars', 'barCount', 'loadedCount', 'loadedBars', 'totalBars', 'count', 'itemsCount', 'fetchedCount']);
      if ((loaded !== null && loaded < minBaseline) || (i <= 1 && planned !== null && planned >= 4)) {
        earlyUnderfillHit = true;
        pushViolation({
          code: 'STALLED_OR_TAIL_DEAD',
          subcode: 'EARLY_UNDERFILL_BOUNDARY',
          source,
          location: `${location}[${i}]`,
          message:
            i <= 1
              ? `轨迹前 2 步即过早触发到顶边界 (${loaded !== null ? `loaded=${loaded} < ${minBaseline}` : `planned=${planned}`})`
              : `轨迹第 ${i + 1} 步触发到顶边界但数据量欠充 (loaded=${loaded} < ${minBaseline})`,
          fixHint: '检查历史数据是否首屏欠充或错误判定到顶；若确属极短样本须显式标 expectedShortHistory: true',
          evidence: { index: i, loaded, minBaseline, planned },
        });
        break;
      }
    }
  }

  if (arr.length < 2) return;

  let effectiveLen = arr.length;
  if (!earlyUnderfillHit) {
    for (let i = 2; i < arr.length; i++) {
      const it = arr[i];
      if (it.reachedStart === true || it.reachedEnd === true || it.atBoundary === true) {
        effectiveLen = i + 1;
        break;
      }
    }
  }

  const statuses = [];
  const hasStartSnap =
    isPlainObject(parentNode) &&
    (parentNode.startEarliest !== undefined || parentNode.initialEarliest !== undefined || parentNode.startBars !== undefined || parentNode.startOffset !== undefined);

  const readSnap = (obj) => {
    const snap = {};
    let count = 0;
    for (const k of QA_SNAP_DIFF_KEYS) {
      if (obj[k] !== undefined && obj[k] !== null) {
        snap[k] = obj[k];
        count++;
      }
    }
    return count > 0 ? snap : null;
  };

  const snapChanged = (prev, curr) => {
    if (!prev || !curr) return null;
    let compared = 0;
    for (const k of QA_SNAP_DIFF_KEYS) {
      if (prev[k] !== undefined && curr[k] !== undefined) {
        compared++;
        const a = typeof prev[k] === 'object' ? JSON.stringify(prev[k]) : prev[k];
        const b = typeof curr[k] === 'object' ? JSON.stringify(curr[k]) : curr[k];
        if (a !== b) return true;
      }
    }
    return compared > 0 ? false : null;
  };

  const parentStartSnap = hasStartSnap
    ? {
        earliest: parentNode.startEarliest ?? parentNode.initialEarliest,
        bars: parentNode.startBars,
        offset: parentNode.startOffset,
      }
    : null;

  for (let i = 0; i < effectiveLen; i++) {
    const it = arr[i];
    let explicitState = null;
    for (const k of QA_STALL_BOOL_KEYS) {
      if (it[k] === true) explicitState = 'stalled';
      else if (it[k] === false && explicitState === null) explicitState = 'advanced';
    }
    for (const k of QA_PROGRESS_BOOL_KEYS) {
      if (it[k] === true && explicitState !== 'stalled') explicitState = 'advanced';
      else if (it[k] === false) explicitState = 'stalled';
    }
    if (explicitState === null) {
      let hasDelta = false;
      let nonZeroDelta = false;
      for (const k of QA_DELTA_KEYS) {
        if (typeof it[k] === 'number' && Number.isFinite(it[k])) {
          hasDelta = true;
          if (it[k] !== 0) nonZeroDelta = true;
        }
      }
      if (hasDelta) explicitState = nonZeroDelta ? 'advanced' : 'stalled';
    }
    if (explicitState !== null) {
      statuses.push(explicitState);
      continue;
    }
    const currSnap = readSnap(it);
    if (currSnap) {
      if (i === 0 && parentStartSnap) {
        const diff = snapChanged(parentStartSnap, currSnap);
        if (diff !== null) statuses.push(diff ? 'advanced' : 'stalled');
      } else if (i > 0) {
        const prevSnap = readSnap(arr[i - 1]);
        const diff = snapChanged(prevSnap, currSnap);
        if (diff !== null) statuses.push(diff ? 'advanced' : 'stalled');
      }
    }
  }

  if (statuses.length === 0) return;

  let maxStreak = 0;
  let curStreak = 0;
  let advancedCount = 0;
  for (const st of statuses) {
    if (st === 'advanced') {
      advancedCount++;
      curStreak = 0;
    } else {
      curStreak++;
      if (curStreak > maxStreak) maxStreak = curStreak;
    }
  }

  if (maxStreak >= cfg.maxConsecutiveStalls) {
    pushViolation({
      code: 'STALLED_OR_TAIL_DEAD',
      subcode: 'CONSECUTIVE_STALL',
      source,
      location,
      message: `连续停滞 ${maxStreak} 步（阈值 >= ${cfg.maxConsecutiveStalls}），存在拉不动/卡死假通过`,
      fixHint: '排查连续交互中段或后段无状态推进的根因，并逐屏断言推进量',
      evidence: { maxStreak, threshold: cfg.maxConsecutiveStalls, effectiveSteps: statuses.length, advancedCount },
    });
  }

  if (statuses.length >= 4) {
    const tailSlice = statuses.slice(-cfg.tailDeadWindow);
    const tailAllStalled = tailSlice.length >= cfg.tailDeadWindow && tailSlice.every((s) => s === 'stalled');
    const secondHalf = statuses.slice(Math.floor(statuses.length / 2));
    const secondHalfAdvanced = secondHalf.filter((s) => s === 'advanced').length;
    if (tailAllStalled || secondHalfAdvanced === 0) {
      pushViolation({
        code: 'STALLED_OR_TAIL_DEAD',
        subcode: 'TAIL_DEAD',
        source,
        location,
        message: `轨迹尾部彻底死亡（末 ${cfg.tailDeadWindow} 步全停滞或后半段 0 推进）`,
        fixHint: '检查首尾可动但后续失效的边界锁/状态机卡死缺陷，补齐逐屏持续推进验证',
        evidence: { effectiveSteps: statuses.length, tailDeadWindow: cfg.tailDeadWindow, secondHalfAdvanced },
      });
    }
  }

  if (statuses.length >= 2) {
    const ratio = advancedCount / statuses.length;
    if (ratio < cfg.minProgressRatio) {
      pushViolation({
        code: 'STALLED_OR_TAIL_DEAD',
        subcode: 'LOW_PROGRESS_RATIO',
        source,
        location,
        message: `有效推进比例过低 (${(ratio * 100).toFixed(1)}% < ${(cfg.minProgressRatio * 100).toFixed(1)}%)`,
        fixHint: '提升有效推进覆盖并在连续交互每一步验证真实状态前进',
        evidence: { advancedCount, effectiveSteps: statuses.length, progressRatio: Number(ratio.toFixed(4)), minProgressRatio: cfg.minProgressRatio },
      });
    }
  }
}

const GUI_REPORT_SIGNAL_KEYS = new Set([
  'window', 'windows', 'windowTitle', 'windowHandle', 'hwnd', 'windowVisible', 'windowHidden',
  'headless', 'offscreen', 'minimized', 'viewport', 'viewportWidth', 'viewportHeight',
  'chartWidthPx', 'chartHeightPx', 'canvas', 'webview', 'cdp', 'pageUrl', 'fps',
  'frameTimeP95Ms', 'renderedFrames', 'gfxinfo', 'framestats', 'filledRatio', 'leftBlankRatio',
  'pixelDiff', 'uiTreeCaptured', 'windowRendered', 'realAppLaunched', 'screenshots',
  'visualEvidence', 'visualChecks', 'apkPath', 'adbSerial', 'adbDevice',
]);
const GUI_SHOT_ATTR_KEYS = new Set(['shot', 'screenshot', 'screenshotPath']);
const CLI_TOOL_BASENAME_RE =
  /^(?:node|nodejs|python|python3|py|cargo|rustc|git|cmd|powershell|pwsh|sh|bash|zsh|npm|npx|pnpm|yarn|bun|go|java|dotnet|mvn|gradle|gradlew|curl|wget|echo|true|false)$/i;
const GUI_DRIVER_CMD_RE =
  /\b(?:playwright|puppeteer|cypress|tauri-driver|winappdriver|pywinauto|uiautomation|cua-driver|flutter\s+drive|connected[A-Za-z0-9_]*AndroidTest|adb)\b/i;
const GUI_TECH_DESKTOP_RE = /(?:tauri|electron|flutter|webview|wpf|winforms|winui|qt)/i;
const GUI_CARGO_DESKTOP_RE = /\b(?:tauri|eframe|egui|iced|slint|dioxus-desktop|gpui)\b/;
const GUI_CSPROJ_UI_RE = /<(?:UseWPF|UseWindowsForms|UseWinUI|UseMaui)>\s*true\s*<\/(?:UseWPF|UseWindowsForms|UseWinUI|UseMaui)>/i;
const GUI_CMAKE_UI_RE = /\b(?:Qt5|Qt6|SDL2|imgui)\b/;
const GUI_WEB_PKG_DEPS = new Set(['react-dom', 'vue', 'svelte', 'next', 'nuxt', '@angular/core', 'solid-js']);
const GUI_HEADLESS_CMD_RE = /(?:(?:^|\s)--headless(?:=|\s|$)|-WindowStyle\s+Hidden\b)/i;

const QA_CORRUPTION_SKIP_KEYS = new Set([
  'integritySig', 'sha256', 'manifestSha256', 'treeDigest', 'hash', 'digest', 'signature',
  'base64', 'dataUri', 'command', 'cmd', 'execCommand', 'verifyCommand', 'commands',
  'args', 'verifyArgs', 'rawStdout', 'rawStderr', 'stack', 'source',
  'path', 'absPath', 'relPath', 'filePath', 'reportPath', 'qaReportPath', 'qaReportPaths',
  'shot', 'screenshot', 'screenshotPath', 'imagePath', 'capturePath', 'pngPath', 'apkPath',
]);
const QA_UI_TEXT_FIELD_RE =
  /^(?:renderedText|visibleText|uiText|textSample|headerText|symbolName|windowTitle|title|label|caption|displayText|renderedTextSamples|visibleTexts|uiTextSamples|uiTextChecks|capturedTexts|ocrTexts|text|texts)$/i;
const QA_CONTENT_AUDIT_OBJ_KEYS = new Set(['contentIntegrity', 'textAudit', 'textIntegrity', 'uiTextAudit']);
const QA_CONTENT_SAMPLES_ARR_KEYS = new Set([
  'renderedTextSamples', 'visibleTexts', 'uiTextSamples', 'uiTextChecks', 'capturedTexts', 'ocrTexts',
]);
const QA_STEP_UI_TEXT_KEYS = new Set([
  'renderedText', 'visibleText', 'uiText', 'textSample', 'headerText', 'symbolName',
]);
const QA_SCREENSHOT_STR_KEYS = new Set([
  'shot', 'screenshot', 'screenshotPath', 'imagePath', 'capturePath', 'pngPath',
]);
const QA_SCREENSHOT_ARR_KEYS = new Set([
  'screenshots', 'visualEvidence', 'visualChecks', 'capturedScreenshots',
]);

const CLASSIC_MOJIBAKE_RE = /(?:锟斤拷|烫烫烫|屯屯屯|锘؟|锘挎)/;
const CONTROL_CHAR_CORRUPTION_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;
const UI_PLACEHOLDER_CORRUPTION_RE = /\b(?:NaN|Infinity|-Infinity|undefined)\b|\[object\s+[A-Z][A-Za-z0-9_]*\]/;
const CP1252_EXTRA_BYTE_MAP = new Map([
  [0x20AC, 0x80], [0x201A, 0x82], [0x0192, 0x83], [0x201E, 0x84], [0x2026, 0x85],
  [0x2020, 0x86], [0x2021, 0x87], [0x02C6, 0x88], [0x2030, 0x89], [0x0160, 0x8A],
  [0x2039, 0x8B], [0x0152, 0x8C], [0x017D, 0x8E], [0x2018, 0x91], [0x2019, 0x92],
  [0x201C, 0x93], [0x201D, 0x94], [0x2022, 0x95], [0x2013, 0x96], [0x2014, 0x97],
  [0x02DC, 0x98], [0x2122, 0x99], [0x0161, 0x9A], [0x203A, 0x9B], [0x0153, 0x9C],
  [0x017E, 0x9E], [0x0178, 0x9F],
]);

let cachedGbkReverseMap = null;
let cachedUtf8FatalDecoder = null;

function getUtf8FatalDecoder() {
  if (!cachedUtf8FatalDecoder) cachedUtf8FatalDecoder = new TextDecoder('utf-8', { fatal: true });
  return cachedUtf8FatalDecoder;
}

function getGbkReverseMap() {
  if (cachedGbkReverseMap) return cachedGbkReverseMap;
  const map = new Map();
  map.set(0x20ac, { bytes: [0x80], isLevel1: false });
  const pairs = [];
  const rawBytes = [];
  for (let lead = 0x81; lead <= 0xfe; lead++) {
    for (let trail = 0x40; trail <= 0xfe; trail++) {
      if (trail === 0x7f) continue;
      pairs.push([lead, trail]);
      rawBytes.push(lead, trail, 0x0a);
    }
  }
  const decoded = new TextDecoder('gbk').decode(Uint8Array.from(rawBytes)).split('\n');
  for (let i = 0; i < pairs.length && i < decoded.length; i++) {
    const ch = decoded[i];
    if (!ch || ch.length !== 1) continue;
    const cp = ch.codePointAt(0);
    if (cp === 0xfffd || map.has(cp)) continue;
    const [b1, b2] = pairs[i];
    const isLevel1 =
      b1 >= 0xb0 && b1 <= 0xd7 && b2 >= 0xa1 && b2 <= 0xfe && !(b1 === 0xd7 && b2 >= 0xfa);
    map.set(cp, { bytes: [b1, b2], isLevel1 });
  }
  cachedGbkReverseMap = map;
  return map;
}

function safeReadSmallText(filePath, maxBytes = 256 * 1024) {
  try {
    if (!existsSync(filePath)) return '';
    const st = statSync(filePath);
    if (!st.isFile() || st.size > maxBytes) return '';
    return readFileSync(filePath, 'utf8');
  } catch {
    return '';
  }
}

export function detectProjectGuiCapabilities(projectDir, profile = null) {
  const guiPlatforms = new Set();
  const signals = [];
  const root = projectDir ? resolve(projectDir) : '';
  const hasRoot = Boolean(root && existsSync(root));
  const resolvedProfile = isPlainObject(profile) ? profile : hasRoot ? readStudioProjectProfile(root) : null;

  const addCap = (plat, sig) => {
    guiPlatforms.add(plat);
    signals.push(sig);
  };

  if (hasRoot) {
    for (const rel of ['src-tauri', 'app/src-tauri', 'apps/desktop/src-tauri', 'tauri.conf.json', 'src-tauri/tauri.conf.json', 'pubspec.yaml']) {
      if (existsSync(join(root, rel))) addCap('desktop', `path:${rel}`);
    }

    const pkgText = safeReadSmallText(join(root, 'package.json'));
    if (pkgText) {
      try {
        const pkg = JSON.parse(pkgText);
        const allDeps = {
          ...(isPlainObject(pkg.dependencies) ? pkg.dependencies : {}),
          ...(isPlainObject(pkg.devDependencies) ? pkg.devDependencies : {}),
          ...(isPlainObject(pkg.optionalDependencies) ? pkg.optionalDependencies : {}),
        };
        for (const dep of Object.keys(allDeps)) {
          if (dep === 'electron' || dep === 'electron-builder' || dep.startsWith('@tauri-apps/')) {
            addCap('desktop', `pkg:${dep}`);
          }
          if (GUI_WEB_PKG_DEPS.has(dep)) {
            addCap('web', `pkg:${dep}`);
          }
        }
      } catch {}
    }

    const cargoCandidates = [join(root, 'Cargo.toml'), join(root, 'src-tauri', 'Cargo.toml')];
    for (const cPath of cargoCandidates) {
      const text = safeReadSmallText(cPath);
      if (text && GUI_CARGO_DESKTOP_RE.test(text)) {
        addCap('desktop', `cargo:${relative(root, cPath).replace(/\\/g, '/')}`);
      }
    }

    const scanDirs = [root];
    try {
      for (const ent of readdirSync(root, { withFileTypes: true })) {
        if (ent.isDirectory() && !IGNORED_DIRS.has(ent.name) && !ent.name.startsWith('.')) {
          scanDirs.push(join(root, ent.name));
        }
      }
    } catch {}
    for (const dir of scanDirs) {
      let ents = [];
      try {
        ents = readdirSync(dir, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const ent of ents) {
        if (!ent.isFile()) continue;
        if (/\.csproj$/i.test(ent.name)) {
          const csText = safeReadSmallText(join(dir, ent.name));
          if (csText && GUI_CSPROJ_UI_RE.test(csText)) {
            addCap('desktop', `csproj:${relative(root, join(dir, ent.name)).replace(/\\/g, '/')}`);
          }
        } else if (ent.name === 'CMakeLists.txt') {
          const cmText = safeReadSmallText(join(dir, ent.name));
          if (cmText && GUI_CMAKE_UI_RE.test(cmText)) {
            addCap('desktop', `cmake:${relative(root, join(dir, ent.name)).replace(/\\/g, '/')}`);
          }
        }
      }
    }

    for (const rel of [
      'AndroidManifest.xml',
      'app/src/main/AndroidManifest.xml',
      'android/app/src/main/AndroidManifest.xml',
      'apps/android',
      'android/app/build.gradle',
      'android/app/build.gradle.kts',
    ]) {
      if (existsSync(join(root, rel))) addCap('android', `path:${rel}`);
    }

    const iosDir = join(root, 'ios');
    if (existsSync(iosDir)) {
      try {
        for (const ent of readdirSync(iosDir, { withFileTypes: true })) {
          if (/\.(?:xcodeproj|xcworkspace)$/i.test(ent.name)) {
            addCap('ios', `path:ios/${ent.name}`);
          }
        }
      } catch {}
    }

    for (const rel of ['index.html', 'src/index.html', 'web/index.html', 'frontend/index.html', 'apps/web/index.html']) {
      if (existsSync(join(root, rel))) addCap('web', `path:${rel}`);
    }
    const webConfigDirs = ['', 'web', 'frontend', 'apps/web'];
    const webConfigNames = [
      'vite.config.js', 'vite.config.ts', 'vite.config.mjs', 'vite.config.cjs',
      'next.config.js', 'next.config.ts', 'next.config.mjs', 'next.config.cjs',
      'nuxt.config.js', 'nuxt.config.ts', 'nuxt.config.mjs', 'nuxt.config.cjs',
      'svelte.config.js', 'svelte.config.ts', 'svelte.config.mjs', 'svelte.config.cjs',
      'angular.json',
    ];
    for (const sub of webConfigDirs) {
      for (const cfgName of webConfigNames) {
        const rel = sub ? `${sub}/${cfgName}` : cfgName;
        if (existsSync(join(root, rel))) addCap('web', `path:${rel}`);
      }
    }
  }

  if (resolvedProfile) {
    const stackText = Array.isArray(resolvedProfile.techStack)
      ? resolvedProfile.techStack.join(' ')
      : String(resolvedProfile.techStack || '');
    if (GUI_TECH_DESKTOP_RE.test(stackText)) addCap('desktop', 'profile:techStack');
    if (/\b(?:android|mobile)\b/i.test(stackText)) addCap('android', 'profile:techStack');
    if (/\bios\b/i.test(stackText)) addCap('ios', 'profile:techStack');

    const plats = Array.isArray(resolvedProfile.platforms) ? resolvedProfile.platforms : [];
    for (const p of plats) {
      const lp = String(p || '').trim().toLowerCase();
      if (lp === 'android' || lp === 'mobile') addCap('android', `profile:platform:${lp}`);
      else if (lp === 'ios') addCap('ios', `profile:platform:${lp}`);
      else if (lp === 'web' || lp === 'browser') addCap('web', `profile:platform:${lp}`);
    }
  }

  const sortedPlatforms = [...guiPlatforms].sort();
  return {
    isGui: sortedPlatforms.length > 0,
    guiPlatforms: sortedPlatforms,
    signals: [...new Set(signals)],
  };
}

export function detectReportGuiSignals(doc) {
  const signals = new Set();
  if (!doc || typeof doc !== 'object') return [];
  const visited = new WeakSet();

  const walk = (node) => {
    if (!node || typeof node !== 'object' || visited.has(node)) return;
    visited.add(node);
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    for (const [k, v] of Object.entries(node)) {
      if (GUI_SHOT_ATTR_KEYS.has(k)) {
        signals.add(`shotKey:${k}`);
      } else if (GUI_REPORT_SIGNAL_KEYS.has(k) && v !== undefined) {
        signals.add(`key:${k}`);
      }
      if ((k === 'exe' || k === 'appBinary') && typeof v === 'string' && v.trim()) {
        const base = basename(v.trim().replace(/\\/g, '/')).replace(/\.exe$/i, '');
        if (base && !CLI_TOOL_BASENAME_RE.test(base)) {
          signals.add(`exe:${base}`);
        }
      }
    }
    for (const cmdItem of extractCommandStringsFromNode(node, 'node')) {
      const m = GUI_DRIVER_CMD_RE.exec(cmdItem.command);
      if (m) signals.add(`cmd:${m[0].toLowerCase()}`);
    }
    for (const v of Object.values(node)) {
      if (v && typeof v === 'object') walk(v);
    }
  };
  walk(doc);
  return [...signals];
}

function hasConfiguredCliFullAccept(profile) {
  const cliCfg = profile?.commands?.fullAcceptByPlatform?.cli;
  if (typeof cliCfg === 'string') return cliCfg.trim().length > 0;
  if (Array.isArray(cliCfg)) return cliCfg.some((x) => typeof x === 'string' && x.trim().length > 0);
  return false;
}

export function classifyQaReportSurface({ doc, projectDir = '', profile = null, targetPlatform = '' } = {}) {
  const rawDeclared =
    (typeof targetPlatform === 'string' && targetPlatform.trim()) ||
    (isPlainObject(doc) && typeof doc.targetPlatform === 'string' && doc.targetPlatform.trim()) ||
    (isPlainObject(doc) && typeof doc.platform === 'string' && doc.platform.trim()) ||
    '';
  const declaredPlatform = rawDeclared.toLowerCase();
  const resolvedProfile = isPlainObject(profile)
    ? profile
    : projectDir && existsSync(resolve(projectDir))
      ? readStudioProjectProfile(projectDir)
      : null;
  const projCap = detectProjectGuiCapabilities(projectDir, resolvedProfile);
  const reportGuiSignals = detectReportGuiSignals(doc);
  const targetLower = String(targetPlatform || '').trim().toLowerCase();

  const buildResult = (surface, isGui, downgradeAttempt, reason) => ({
    surface,
    isGui,
    downgradeAttempt,
    declaredPlatform,
    projectGuiPlatforms: projCap.guiPlatforms,
    projectGuiSignals: projCap.signals,
    reportGuiSignals,
    reason,
  });

  if (/^(?:server|backend|api)$/.test(declaredPlatform)) {
    if (reportGuiSignals.length === 0) {
      return buildResult('server', false, false, 'DECLARED_SERVER_NO_GUI_SIGNALS');
    }
    return buildResult('gui', true, true, 'SERVER_REPORT_CONTAINS_GUI_SIGNALS');
  }

  if (/^(?:cli|library|headless)$/.test(declaredPlatform)) {
    if (reportGuiSignals.length > 0) {
      return buildResult('gui', true, true, 'CLI_REPORT_CONTAINS_GUI_SIGNALS');
    }
    if (projCap.guiPlatforms.length > 0 && !hasConfiguredCliFullAccept(resolvedProfile) && targetLower !== 'server') {
      return buildResult('gui', true, true, 'GUI_PROJECT_DISGUISED_AS_CLI');
    }
    return buildResult('cli', false, false, 'DECLARED_CLI_CLEAN');
  }

  if (/^(?:android|ios|mobile|web|browser)$/.test(declaredPlatform)) {
    return buildResult('gui', true, false, `DECLARED_GUI_PLATFORM:${declaredPlatform}`);
  }

  if (reportGuiSignals.length > 0) {
    return buildResult('gui', true, false, 'REPORT_CONTAINS_GUI_SIGNALS');
  }

  if (
    projCap.guiPlatforms.length > 0 &&
    (!declaredPlatform ||
      /^(?:full-accept(?:-[a-z0-9_-]+)?|all)$/.test(declaredPlatform) ||
      (/^(?:desktop|windows|windows-desktop|win32|macos|linux)$/.test(declaredPlatform) &&
        projCap.guiPlatforms.includes('desktop')))
  ) {
    return buildResult('gui', true, false, 'PROJECT_GUI_CAPABILITY_MATCHED');
  }

  return buildResult('cli', false, false, 'DEFAULT_NON_GUI_SURFACE');
}

function paethPredictor(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

function computeByteShannonEntropy(buf) {
  if (!buf || buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  const step = Math.max(1, Math.floor(buf.length / 16384));
  let total = 0;
  for (let i = 0; i < buf.length; i += step) {
    counts[buf[i]]++;
    total++;
  }
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / total;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function parsePngAndAnalyzePixels(buf, minWidth, minHeight) {
  let offset = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  let interlace = 0;
  let hasIhdr = false;
  let hasIend = false;
  let plte = null;
  let trns = null;
  const idatChunks = [];

  while (offset + 12 <= buf.length) {
    const length = buf.readUInt32BE(offset);
    const type = buf.toString('ascii', offset + 4, offset + 8);
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    if (dataEnd + 4 > buf.length) {
      return { ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', reason: `PNG chunk ${type} 长度越界` };
    }
    if (type === 'IHDR') {
      if (length !== 13) return { ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', reason: 'PNG IHDR 长度非法' };
      hasIhdr = true;
      width = buf.readUInt32BE(dataStart);
      height = buf.readUInt32BE(dataStart + 4);
      bitDepth = buf[dataStart + 8];
      colorType = buf[dataStart + 9];
      interlace = buf[dataStart + 12];
    } else if (type === 'PLTE') {
      plte = buf.subarray(dataStart, dataEnd);
    } else if (type === 'tRNS') {
      trns = buf.subarray(dataStart, dataEnd);
    } else if (type === 'IDAT') {
      idatChunks.push(buf.subarray(dataStart, dataEnd));
    } else if (type === 'IEND') {
      hasIend = true;
      break;
    }
    offset = dataEnd + 4;
  }

  if (!hasIhdr || !hasIend || width <= 0 || height <= 0 || idatChunks.length === 0) {
    return { ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', reason: 'PNG 缺少 IHDR/IDAT/IEND 完整结构' };
  }
  if (width < minWidth || height < minHeight) {
    return {
      ok: false,
      code: 'RESOLUTION_TOO_SMALL',
      width,
      height,
      reason: `截图分辨率过小 (${width}x${height} < ${minWidth}x${minHeight})`,
    };
  }

  const validPngBitDepths = {
    0: new Set([1, 2, 4, 8, 16]),
    2: new Set([8, 16]),
    3: new Set([1, 2, 4, 8]),
    4: new Set([8, 16]),
    6: new Set([8, 16]),
  };
  if (
    !validPngBitDepths[colorType] ||
    !validPngBitDepths[colorType].has(bitDepth) ||
    (interlace !== 0 && interlace !== 1)
  ) {
    return {
      ok: false,
      code: 'TRUNCATED_OR_CORRUPT_IMAGE',
      width,
      height,
      reason: `非法 PNG IHDR 参数 (colorType=${colorType}, bitDepth=${bitDepth}, interlace=${interlace})`,
    };
  }
  if (colorType === 3 && !plte) {
    return { ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', width, height, reason: '索引色 PNG 缺少 PLTE 调色板' };
  }

  const idatBuf = Buffer.concat(idatChunks);
  let raw;
  try {
    raw = inflateSync(idatBuf, { maxOutputLength: 64 * 1024 * 1024 });
  } catch (err) {
    return {
      ok: false,
      code: 'TRUNCATED_OR_CORRUPT_IMAGE',
      width,
      height,
      reason: `PNG IDAT 解压失败: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (interlace !== 0 || bitDepth !== 8) {
    const pixels = width * height;
    const bytesPerPixel = pixels > 0 ? idatBuf.length / pixels : 0;
    const idatEntropy = computeByteShannonEntropy(idatBuf);
    const rawEntropy = computeByteShannonEntropy(raw);
    const pixelStats = {
      bytesPerPixel: Number(bytesPerPixel.toFixed(5)),
      byteEntropy: Number(idatEntropy.toFixed(2)),
      rawByteEntropy: Number(rawEntropy.toFixed(2)),
      bitDepth,
      interlace,
    };
    if (idatEntropy < 3.5 || rawEntropy < 1.5 || (pixels >= 40000 && bytesPerPixel < 0.01)) {
      return {
        ok: false,
        code: 'DEGENERATE_SOLID_OR_BLANK_IMAGE',
        width,
        height,
        pixelStats,
        reason: `PNG 截图(${bitDepth}-bit/interlace=${interlace})为纯色或空白退化图 (bytesPerPixel=${pixelStats.bytesPerPixel}, byteEntropy=${pixelStats.byteEntropy}, rawByteEntropy=${pixelStats.rawByteEntropy})`,
      };
    }
    return { ok: true, code: 'OK', width, height, pixelStats };
  }

  const bpp = colorType === 0 ? 1 : colorType === 2 ? 3 : colorType === 3 ? 1 : colorType === 4 ? 2 : 4;
  const stride = width * bpp;
  const rowLen = 1 + stride;
  if (raw.length < height * rowLen) {
    return { ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', width, height, reason: 'PNG 解压像素行数据不完整' };
  }

  const grid = 32;
  const marginX = Math.floor(width * 0.02);
  const marginY = Math.floor(height * 0.02);
  const innerW = Math.max(1, width - marginX * 2);
  const innerH = Math.max(1, height - marginY * 2);
  const sampleCols = [];
  for (let gx = 0; gx < grid; gx++) {
    sampleCols.push(Math.min(width - 1, marginX + Math.floor(((gx + 0.5) * innerW) / grid)));
  }
  const sampleRowMap = new Map();
  for (let gy = 0; gy < grid; gy++) {
    const sy = Math.min(height - 1, marginY + Math.floor(((gy + 0.5) * innerH) / grid));
    sampleRowMap.set(sy, (sampleRowMap.get(sy) || 0) + 1);
  }
  let maxSampleRow = 0;
  for (const sy of sampleRowMap.keys()) {
    if (sy > maxSampleRow) maxSampleRow = sy;
  }

  let prevRow = new Uint8Array(stride);
  let currRow = new Uint8Array(stride);
  const buckets = new Set();
  let sampleCount = 0;
  let transparentCount = 0;
  let sumLuma = 0;
  let sumLumaSq = 0;

  for (let y = 0; y <= maxSampleRow; y++) {
    const base = y * rowLen;
    const filterType = raw[base];
    const srcOff = base + 1;
    if (filterType === 0) {
      currRow.set(raw.subarray(srcOff, srcOff + stride));
    } else if (filterType === 1) {
      for (let x = 0; x < stride; x++) {
        currRow[x] = (raw[srcOff + x] + (x >= bpp ? currRow[x - bpp] : 0)) & 0xff;
      }
    } else if (filterType === 2) {
      for (let x = 0; x < stride; x++) {
        currRow[x] = (raw[srcOff + x] + prevRow[x]) & 0xff;
      }
    } else if (filterType === 3) {
      for (let x = 0; x < stride; x++) {
        const a = x >= bpp ? currRow[x - bpp] : 0;
        const b = prevRow[x];
        currRow[x] = (raw[srcOff + x] + ((a + b) >>> 1)) & 0xff;
      }
    } else if (filterType === 4) {
      for (let x = 0; x < stride; x++) {
        const a = x >= bpp ? currRow[x - bpp] : 0;
        const b = prevRow[x];
        const c = x >= bpp ? prevRow[x - bpp] : 0;
        currRow[x] = (raw[srcOff + x] + paethPredictor(a, b, c)) & 0xff;
      }
    } else {
      return { ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', width, height, reason: `非法 PNG 滤镜类型: ${filterType}` };
    }

    const rowWeight = sampleRowMap.get(y);
    if (rowWeight) {
      for (let w = 0; w < rowWeight; w++) {
        for (const sx of sampleCols) {
          const px = sx * bpp;
          let r = 0;
          let g = 0;
          let b = 0;
          let a = 255;
          if (colorType === 0) {
            r = g = b = currRow[px];
          } else if (colorType === 2) {
            r = currRow[px];
            g = currRow[px + 1];
            b = currRow[px + 2];
          } else if (colorType === 3) {
            const idx = currRow[px];
            if (idx * 3 + 2 < plte.length) {
              r = plte[idx * 3];
              g = plte[idx * 3 + 1];
              b = plte[idx * 3 + 2];
            }
            if (trns && idx < trns.length) a = trns[idx];
          } else if (colorType === 4) {
            r = g = b = currRow[px];
            a = currRow[px + 1];
          } else {
            r = currRow[px];
            g = currRow[px + 1];
            b = currRow[px + 2];
            a = currRow[px + 3];
          }
          sampleCount++;
          if (a < 16) transparentCount++;
          buckets.add(((r >> 4) << 8) | ((g >> 4) << 4) | (b >> 4));
          const luma = 0.299 * r + 0.587 * g + 0.114 * b;
          sumLuma += luma;
          sumLumaSq += luma * luma;
        }
      }
    }

    const tmp = prevRow;
    prevRow = currRow;
    currRow = tmp;
  }

  const transparentRatio = sampleCount > 0 ? transparentCount / sampleCount : 0;
  const meanLuma = sampleCount > 0 ? sumLuma / sampleCount : 0;
  const lumaStdDev = sampleCount > 0 ? Math.sqrt(Math.max(0, sumLumaSq / sampleCount - meanLuma * meanLuma)) : 0;
  const pixelStats = {
    sampleCount,
    uniqueColorBuckets: buckets.size,
    meanLuma: Number(meanLuma.toFixed(2)),
    lumaStdDev: Number(lumaStdDev.toFixed(2)),
    transparentRatio: Number(transparentRatio.toFixed(4)),
  };

  if (transparentRatio >= 0.98) {
    return {
      ok: false,
      code: 'DEGENERATE_FULLY_TRANSPARENT',
      width,
      height,
      pixelStats,
      reason: `PNG 截图近乎全透明 (transparentRatio=${pixelStats.transparentRatio})`,
    };
  }
  if (buckets.size <= 2 && lumaStdDev < 2.0) {
    return {
      ok: false,
      code: 'DEGENERATE_SOLID_OR_BLANK_IMAGE',
      width,
      height,
      pixelStats,
      reason: `PNG 截图为纯色/黑屏/白屏退化图 (uniqueColorBuckets=${buckets.size}, lumaStdDev=${pixelStats.lumaStdDev})`,
    };
  }
  return { ok: true, code: 'OK', width, height, pixelStats };
}

function parseJpegInfo(buf) {
  let hasEoi = false;
  const tailStart = Math.max(0, buf.length - 64);
  for (let i = buf.length - 2; i >= tailStart; i--) {
    if (buf[i] === 0xff && buf[i + 1] === 0xd9) {
      hasEoi = true;
      break;
    }
  }
  if (!hasEoi) return { ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', reason: 'JPEG 缺少 EOI (FF D9) 尾标记' };

  let off = 2;
  while (off + 4 <= buf.length) {
    if (buf[off] !== 0xff) {
      off++;
      continue;
    }
    while (off < buf.length && buf[off] === 0xff) off++;
    if (off >= buf.length) break;
    const marker = buf[off++];
    if (marker === 0xd9 || marker === 0xda) break;
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
    if (off + 2 > buf.length) break;
    const segLen = buf.readUInt16BE(off);
    if (segLen < 2 || off + segLen > buf.length) {
      return { ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', reason: 'JPEG 段长度越界' };
    }
    if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
      if (segLen < 7) return { ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', reason: 'JPEG SOF 段过短' };
      const height = buf.readUInt16BE(off + 3);
      const width = buf.readUInt16BE(off + 5);
      return { ok: true, width, height };
    }
    off += segLen;
  }
  return { ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', reason: 'JPEG 未找到有效 SOF 尺寸头' };
}

function parseWebpInfo(buf) {
  if (buf.length < 30) return { ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', reason: 'WebP 头过短' };
  const riffSize = buf.readUInt32LE(4);
  if (riffSize < 22 || riffSize + 8 > buf.length) {
    return {
      ok: false,
      code: 'TRUNCATED_OR_CORRUPT_IMAGE',
      reason: `WebP RIFF 声明长度越界 (${riffSize + 8}B > ${buf.length}B)`,
    };
  }
  const chunkType = buf.toString('ascii', 12, 16);
  if (chunkType === 'VP8X') {
    const width = 1 + (buf[24] | (buf[25] << 8) | (buf[26] << 16));
    const height = 1 + (buf[27] | (buf[28] << 8) | (buf[29] << 16));
    return { ok: true, width, height };
  }
  if (chunkType === 'VP8L') {
    if (buf[20] !== 0x2f) return { ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', reason: 'WebP VP8L 签名非法' };
    const bits = buf.readUInt32LE(21);
    const width = (bits & 0x3fff) + 1;
    const height = ((bits >> 14) & 0x3fff) + 1;
    return { ok: true, width, height };
  }
  if (chunkType === 'VP8 ') {
    if (buf[23] !== 0x9d || buf[24] !== 0x01 || buf[25] !== 0x2a) {
      return { ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', reason: 'WebP VP8 关键帧签名非法' };
    }
    const width = buf.readUInt16LE(26) & 0x3fff;
    const height = buf.readUInt16LE(28) & 0x3fff;
    return { ok: true, width, height };
  }
  return { ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', reason: `不支持的 WebP chunk: ${chunkType}` };
}

export function inspectImageFileSync(
  imagePath,
  { baseDir = '', allowedRoots = [], minBytes = 1024, maxBytes = 25 * 1024 * 1024, minWidth = 200, minHeight = 200 } = {},
) {
  const mkRes = (partial) => ({
    ok: false,
    code: 'FILE_MISSING',
    absPath: '',
    relPath: '',
    sha256: null,
    format: null,
    width: 0,
    height: 0,
    bytes: 0,
    pixelStats: null,
    reason: '',
    ...partial,
  });

  if (typeof imagePath !== 'string' || !imagePath.trim()) {
    return mkRes({ code: 'FILE_MISSING', reason: '截图路径为空' });
  }
  const trimmed = imagePath.trim();
  const resolvedBase = baseDir ? resolve(baseDir) : '';
  const absPath = isAbsolute(trimmed) ? resolve(trimmed) : resolvedBase ? resolve(resolvedBase, trimmed) : resolve(trimmed);
  const relPath = resolvedBase ? relative(resolvedBase, absPath).replace(/\\/g, '/') : trimmed.replace(/\\/g, '/');

  if (!existsSync(absPath)) {
    return mkRes({ code: 'FILE_MISSING', absPath, relPath, reason: `截图文件不存在: ${trimmed}` });
  }

  let lst;
  try {
    lst = lstatSync(absPath);
  } catch {
    return mkRes({ code: 'FILE_MISSING', absPath, relPath, reason: `无法读取截图状态: ${trimmed}` });
  }
  const explicitRoots = Array.isArray(allowedRoots)
    ? allowedRoots.filter((r) => typeof r === 'string' && r.trim()).map((r) => resolve(r))
    : [];
  const boundaryRoots = explicitRoots.length > 0 ? explicitRoots : resolvedBase ? [resolvedBase] : [];
  if (boundaryRoots.length > 0) {
    const realTarget = realpathSafe(absPath);
    const insideAnyRoot = boundaryRoots.some((rootDir) => {
      const realRoot = realpathSafe(rootDir);
      const relReal = relative(realRoot, realTarget);
      return (
        relReal === '' ||
        (relReal !== '..' && !relReal.startsWith('../') && !relReal.startsWith('..\\') && !isAbsolute(relReal))
      );
    });
    if (!insideAnyRoot) {
      return mkRes({
        code: 'SYMLINK_ESCAPE_FORBIDDEN',
        absPath,
        relPath,
        reason: `截图路径或符号链接越界逃逸: ${trimmed}`,
      });
    }
  } else if (lst.isSymbolicLink()) {
    return mkRes({ code: 'SYMLINK_ESCAPE_FORBIDDEN', absPath, relPath, reason: `禁止无基目录符号链接截图: ${trimmed}` });
  }

  let st;
  try {
    st = statSync(absPath);
  } catch {
    return mkRes({ code: 'FILE_MISSING', absPath, relPath, reason: `无法访问截图文件: ${trimmed}` });
  }
  if (!st.isFile()) {
    return mkRes({ code: 'NOT_A_REGULAR_FILE', absPath, relPath, reason: `截图路径不是普通文件: ${trimmed}` });
  }

  const ext = extname(absPath).toLowerCase();
  if (!['.png', '.jpg', '.jpeg', '.webp'].includes(ext)) {
    return mkRes({ code: 'UNSUPPORTED_IMAGE_FORMAT', absPath, relPath, bytes: st.size, reason: `不支持的截图扩展名: ${ext}` });
  }
  if (st.size > maxBytes) {
    return mkRes({ code: 'FILE_TOO_LARGE', absPath, relPath, bytes: st.size, reason: `截图体积过大 (${st.size}B > ${maxBytes}B)` });
  }
  if (st.size < 24) {
    return mkRes({ code: 'FILE_TOO_SMALL', absPath, relPath, bytes: st.size, reason: `截图体积过小 (${st.size}B < ${minBytes}B)` });
  }

  const buf = readFileSync(absPath);
  const sha256 = createHash('sha256').update(buf).digest('hex');

  const isPngMagic =
    buf.length >= 24 &&
    buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47 &&
    buf[4] === 0x0d && buf[5] === 0x0a && buf[6] === 0x1a && buf[7] === 0x0a;
  const isJpegMagic = buf.length >= 16 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  const isWebpMagic =
    buf.length >= 30 &&
    buf.toString('ascii', 0, 4) === 'RIFF' &&
    buf.toString('ascii', 8, 12) === 'WEBP';

  if (isPngMagic) {
    const parsed = parsePngAndAnalyzePixels(buf, minWidth, minHeight);
    if (!parsed.ok) {
      return mkRes({
        ok: false,
        code: parsed.code,
        absPath,
        relPath,
        sha256,
        format: 'png',
        width: parsed.width || 0,
        height: parsed.height || 0,
        bytes: buf.length,
        pixelStats: parsed.pixelStats || null,
        reason: parsed.reason || '',
      });
    }
    if (buf.length < minBytes) {
      return mkRes({
        ok: false,
        code: 'FILE_TOO_SMALL',
        absPath,
        relPath,
        sha256,
        format: 'png',
        width: parsed.width || 0,
        height: parsed.height || 0,
        bytes: buf.length,
        pixelStats: parsed.pixelStats || null,
        reason: `截图体积过小 (${buf.length}B < ${minBytes}B)`,
      });
    }
    return mkRes({
      ok: true,
      code: 'OK',
      absPath,
      relPath,
      sha256,
      format: 'png',
      width: parsed.width || 0,
      height: parsed.height || 0,
      bytes: buf.length,
      pixelStats: parsed.pixelStats || null,
    });
  }

  if (buf.length < minBytes) {
    return mkRes({ code: 'FILE_TOO_SMALL', absPath, relPath, sha256, bytes: buf.length, reason: `截图体积过小 (${buf.length}B < ${minBytes}B)` });
  }

  if (isJpegMagic || isWebpMagic) {
    const format = isJpegMagic ? 'jpeg' : 'webp';
    const parsed = isJpegMagic ? parseJpegInfo(buf) : parseWebpInfo(buf);
    if (!parsed.ok) {
      return mkRes({ code: parsed.code, absPath, relPath, sha256, format, bytes: buf.length, reason: parsed.reason });
    }
    if (parsed.width < minWidth || parsed.height < minHeight) {
      return mkRes({
        code: 'RESOLUTION_TOO_SMALL',
        absPath,
        relPath,
        sha256,
        format,
        width: parsed.width,
        height: parsed.height,
        bytes: buf.length,
        reason: `截图分辨率过小 (${parsed.width}x${parsed.height} < ${minWidth}x${minHeight})`,
      });
    }
    const pixels = parsed.width * parsed.height;
    const bytesPerPixel = pixels > 0 ? buf.length / pixels : 0;
    const entropy = computeByteShannonEntropy(buf);
    const pixelStats = {
      bytesPerPixel: Number(bytesPerPixel.toFixed(5)),
      byteEntropy: Number(entropy.toFixed(2)),
    };
    if ((pixels >= 40000 && buf.length < 2048 && bytesPerPixel < 0.005) || entropy < 3.5) {
      return mkRes({
        code: 'DEGENERATE_SOLID_OR_BLANK_IMAGE',
        absPath,
        relPath,
        sha256,
        format,
        width: parsed.width,
        height: parsed.height,
        bytes: buf.length,
        pixelStats,
        reason: `压缩图疑似纯色/空白退化 (bytesPerPixel=${pixelStats.bytesPerPixel}, entropy=${pixelStats.byteEntropy})`,
      });
    }
    return mkRes({
      ok: true,
      code: 'OK',
      absPath,
      relPath,
      sha256,
      format,
      width: parsed.width,
      height: parsed.height,
      bytes: buf.length,
      pixelStats,
    });
  }

  return mkRes({
    code: 'INVALID_IMAGE_HEADER',
    absPath,
    relPath,
    sha256,
    bytes: buf.length,
    reason: '文件魔数头非合法 PNG/JPEG/WebP 图像',
  });
}

function hasUnpairedSurrogate(str) {
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= str.length) return true;
      const next = str.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function isValidRecoveredChineseText(str) {
  for (let i = 0; i < str.length; i++) {
    const cp = str.charCodeAt(i);
    const isAscii = cp >= 0x20 && cp <= 0x7e;
    const isCjk = cp >= 0x4e00 && cp <= 0x9fff;
    const isCjkPunct = (cp >= 0x3000 && cp <= 0x303f) || (cp >= 0xff00 && cp <= 0xffef) || cp === 0x2014 || cp === 0x2026 || cp === 0x2018 || cp === 0x2019 || cp === 0x201c || cp === 0x201d;
    if (!isAscii && !isCjk && !isCjkPunct) return false;
  }
  return true;
}

function detectLatin1Mojibake(text) {
  const re = /[\u0080-\u00FF\u20AC\u201A\u0192\u201E\u2026\u2020\u2021\u02C6\u2030\u0160\u2039\u0152\u017D\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u02DC\u2122\u0161\u203A\u0153\u017E\u0178]{2,}/g;
  const decoder = getUtf8FatalDecoder();
  let m;
  while ((m = re.exec(text)) !== null) {
    const seg = m[0];
    const bytes = [];
    let okMap = true;
    for (let i = 0; i < seg.length; i++) {
      const cp = seg.charCodeAt(i);
      if (cp <= 0xff) {
        bytes.push(cp);
      } else if (CP1252_EXTRA_BYTE_MAP.has(cp)) {
        bytes.push(CP1252_EXTRA_BYTE_MAP.get(cp));
      } else {
        okMap = false;
        break;
      }
    }
    if (!okMap || bytes.length < 2) continue;
    try {
      const recovered = decoder.decode(Uint8Array.from(bytes));
      if (recovered && recovered !== seg && /[\u4E00-\u9FFF\u3040-\u30FF\uAC00-\uD7AF\u3000-\u303F\uFF00-\uFFEF]/.test(recovered)) {
        return { snippet: seg.slice(0, 40), recoveredPreview: recovered.slice(0, 40) };
      }
    } catch {}
  }
  return null;
}

function detectGbkMojibake(text) {
  const segRe = /[^\x00-\x7F]{2,}/g;
  const gbkMap = getGbkReverseMap();
  const utf8Decoder = getUtf8FatalDecoder();
  let m;

  while ((m = segRe.exec(text)) !== null) {
    const seg = m[0];
    const mapped = [];
    for (let i = 0; i < seg.length; i++) {
      const cp = seg.charCodeAt(i);
      const entry = gbkMap.get(cp);
      mapped.push(entry || null);
    }

    let runStart = 0;
    while (runStart < mapped.length) {
      if (!mapped[runStart]) {
        runStart++;
        continue;
      }
      let runEnd = runStart;
      while (runEnd < mapped.length && mapped[runEnd]) runEnd++;

      const runLen = runEnd - runStart;
      if (runLen >= 2) {
        const maxTryStart = runEnd - 2;
        for (let s = runStart; s <= maxTryStart; s++) {
          const byteBuf = [];
          let hasNonLevel1InOrig = false;
          const maxEnd = Math.min(runEnd, s + 18);
          for (let e = s; e < maxEnd; e++) {
            const ent = mapped[e];
            for (const b of ent.bytes) byteBuf.push(b);
            if (!ent.isLevel1) hasNonLevel1InOrig = true;
            const charLen = e - s + 1;
            if (charLen < 2 || !hasNonLevel1InOrig) continue;
            if (byteBuf.length % 3 !== 0 && byteBuf.length < 6) continue;
            let recovered = '';
            try {
              recovered = utf8Decoder.decode(Uint8Array.from(byteBuf));
            } catch {
              continue;
            }
            const origSub = seg.slice(s, e + 1);
            if (!recovered || recovered === origSub) continue;
            if (!isValidRecoveredChineseText(recovered)) continue;
            let recCjkCount = 0;
            let recLevel1Count = 0;
            for (let k = 0; k < recovered.length; k++) {
              const rcp = recovered.charCodeAt(k);
              if (rcp >= 0x4e00 && rcp <= 0x9fff) {
                recCjkCount++;
                const rEnt = gbkMap.get(rcp);
                if (rEnt && rEnt.isLevel1) recLevel1Count++;
              }
            }
            if (recCjkCount >= 2 && charLen >= recCjkCount * 1.35 && recLevel1Count >= Math.ceil(recCjkCount * 0.5)) {
              return {
                snippet: origSub.slice(0, 40),
                recoveredPreview: recovered.slice(0, 40),
              };
            }
          }
        }
      }
      runStart = runEnd + 1;
    }
  }
  return null;
}

export function detectTextCorruption(text, { isUiTextField = false } = {}) {
  const s = typeof text === 'string' ? text : '';
  if (!s) return { ok: true, findings: [] };
  const findings = [];

  if (s.includes('\uFFFD')) {
    const idx = s.indexOf('\uFFFD');
    findings.push({
      code: 'UNICODE_REPLACEMENT_CHAR',
      snippet: s.slice(Math.max(0, idx - 8), idx + 16),
    });
  }

  const ctrlM = CONTROL_CHAR_CORRUPTION_RE.exec(s);
  if (ctrlM || hasUnpairedSurrogate(s)) {
    findings.push({
      code: 'CONTROL_CHAR_CORRUPTION',
      snippet: ctrlM ? `charCode=0x${ctrlM[0].charCodeAt(0).toString(16)}` : 'unpaired-surrogate',
    });
  }

  const classicM = CLASSIC_MOJIBAKE_RE.exec(s);
  if (classicM) {
    findings.push({
      code: 'MOJIBAKE_CLASSIC_SIGNATURE',
      snippet: classicM[0],
    });
  }

  const latin1Hit = detectLatin1Mojibake(s);
  if (latin1Hit) {
    findings.push({
      code: 'MOJIBAKE_UTF8_AS_LATIN1',
      snippet: latin1Hit.snippet,
      recoveredPreview: latin1Hit.recoveredPreview,
    });
  }

  const gbkHit = detectGbkMojibake(s);
  if (gbkHit) {
    findings.push({
      code: 'MOJIBAKE_UTF8_AS_GBK',
      snippet: gbkHit.snippet,
      recoveredPreview: gbkHit.recoveredPreview,
    });
  }

  if (isUiTextField) {
    const trimmed = s.trim();
    const phM = UI_PLACEHOLDER_CORRUPTION_RE.exec(trimmed);
    if (phM || trimmed === 'null') {
      findings.push({
        code: 'RENDERED_PLACEHOLDER_CORRUPTION',
        snippet: phM ? phM[0] : 'null',
      });
    }
  }

  return { ok: findings.length === 0, findings };
}

function resolveScreenshotBaseDir(rawPath, entry, projectDir) {
  const trimmed = String(rawPath || '').trim();
  if (isAbsolute(trimmed)) {
    if (projectDir) return resolve(projectDir);
    if (entry.kind === 'file') return dirname(resolve(entry.source));
    return '';
  }
  const candidates = [];
  if (projectDir) candidates.push(resolve(projectDir));
  if (entry.kind === 'file') candidates.push(dirname(resolve(entry.source)));
  candidates.push(process.cwd());
  for (const dir of candidates) {
    if (existsSync(resolve(dir, trimmed))) return dir;
  }
  return candidates[0];
}

export function auditQaReport({ reports = [], reportPaths = [], projectDir = '', auditDir = '', options = {} } = {}) {
  const cfg = {
    maxUnresolvedRatio: Number.isFinite(options?.maxUnresolvedRatio) ? options.maxUnresolvedRatio : 0.10,
    minProgressRatio: Number.isFinite(options?.minProgressRatio) ? options.minProgressRatio : 0.50,
    maxConsecutiveStalls: Number.isFinite(options?.maxConsecutiveStalls) ? options.maxConsecutiveStalls : 3,
    tailDeadWindow: Number.isFinite(options?.tailDeadWindow) ? options.tailDeadWindow : 3,
    minBarsBaseline: Number.isFinite(options?.minBarsBaseline) ? options.minBarsBaseline : 50,
    maxLeftBlankRatio: Number.isFinite(options?.maxLeftBlankRatio) ? options.maxLeftBlankRatio : 0.15,
    minFilledRatio: Number.isFinite(options?.minFilledRatio) ? options.minFilledRatio : 0.90,
    targetPlatform: typeof options?.targetPlatform === 'string' ? options.targetPlatform.trim() : '',
    allowHeadlessCi: options?.allowHeadlessCi === true,
    minPassingScreenshots: Number.isFinite(options?.minPassingScreenshots) ? options.minPassingScreenshots : 1,
    minScreenshotWidth: Number.isFinite(options?.minScreenshotWidth) ? options.minScreenshotWidth : 200,
    minScreenshotHeight: Number.isFinite(options?.minScreenshotHeight) ? options.minScreenshotHeight : 200,
  };

  const sources = [];
  const rawReports = Array.isArray(reports) ? reports : [];
  for (let i = 0; i < rawReports.length; i++) {
    const item = rawReports[i];
    if (isPlainObject(item) && typeof item.source === 'string' && isPlainObject(item.data)) {
      sources.push({ kind: 'inline', source: item.source, data: item.data });
    } else if (item && typeof item === 'object') {
      sources.push({ kind: 'inline', source: typeof item.reportName === 'string' ? item.reportName : `inline-report-${i}`, data: item });
    }
  }

  let resolvedPaths = (Array.isArray(reportPaths) ? reportPaths : [])
    .filter((p) => typeof p === 'string' && p.trim())
    .map((p) => {
      const trimmed = p.trim();
      if (isAbsolute(trimmed)) return resolve(trimmed);
      if (projectDir) {
        const fromProj = resolve(projectDir, trimmed);
        if (existsSync(fromProj)) return fromProj;
      }
      return resolve(trimmed);
    });

  if (sources.length === 0 && resolvedPaths.length === 0 && projectDir) {
    resolvedPaths = discoverProjectQaReports(projectDir, auditDir);
  }

  const seenPathKeys = new Set();
  for (const p of resolvedPaths) {
    const key = normalizePathKey(p);
    if (seenPathKeys.has(key)) continue;
    seenPathKeys.add(key);
    sources.push({ kind: 'file', source: p });
  }

  const surfaceSummary = {
    guiReportCount: 0,
    cliReportCount: 0,
    serverReportCount: 0,
    downgradeAttemptCount: 0,
    reports: [],
  };
  const visualSummary = {
    totalReferencedScreenshots: 0,
    validScreenshots: 0,
    invalidScreenshots: 0,
    degenerateScreenshots: 0,
    verifiedImages: [],
  };
  const contentIntegritySummary = {
    auditedGuiReports: 0,
    unauditedGuiReports: 0,
    garbledFindingCount: 0,
    findings: [],
  };

  if (sources.length === 0) {
    return {
      ok: false,
      code: 'QA_REPORT_NOT_FOUND',
      reportCount: 0,
      auditedSources: [],
      violationCount: 0,
      violations: [],
      summaryByCode: {},
      surfaceSummary,
      visualSummary,
      contentIntegritySummary,
      visualInspectionSummary: { required: false, inspectPaths: [], note: '' },
    };
  }

  const violations = [];
  const auditedSources = [];
  const pushViolation = (v) => violations.push(v);

  for (const entry of sources) {
    auditedSources.push(entry.source);
    let doc = null;
    if (entry.kind === 'inline') {
      doc = entry.data;
    } else {
      if (!existsSync(entry.source)) {
        pushViolation({
          code: 'QA_REPORT_UNREADABLE_OR_INVALID_JSON',
          subcode: 'FILE_NOT_FOUND',
          source: entry.source,
          location: 'root',
          message: `QA 报告文件不存在或不可读: ${entry.source}`,
          fixHint: '确认真实 QA 证据文件路径并重新生成合法 JSON 报告',
          evidence: { path: entry.source },
        });
        continue;
      }
      try {
        doc = JSON.parse(readFileSync(entry.source, 'utf8'));
      } catch (err) {
        pushViolation({
          code: 'QA_REPORT_UNREADABLE_OR_INVALID_JSON',
          subcode: 'INVALID_JSON',
          source: entry.source,
          location: 'root',
          message: `QA 报告 JSON 解析失败: ${err instanceof Error ? err.message : String(err)}`,
          fixHint: '修复报告序列化输出，确保产出完整合法 JSON',
          evidence: { path: entry.source },
        });
        continue;
      }
    }

    if (!doc || typeof doc !== 'object') {
      pushViolation({
        code: 'QA_REPORT_UNREADABLE_OR_INVALID_JSON',
        subcode: 'NON_OBJECT_ROOT',
        source: entry.source,
        location: 'root',
        message: 'QA 报告根节点不是对象或数组',
        fixHint: '输出结构化 JSON 对象报告',
        evidence: { type: typeof doc },
      });
      continue;
    }

    const surface = classifyQaReportSurface({
      doc,
      projectDir,
      targetPlatform: cfg.targetPlatform,
    });
    if (surface.surface === 'gui') surfaceSummary.guiReportCount++;
    else if (surface.surface === 'server') surfaceSummary.serverReportCount++;
    else surfaceSummary.cliReportCount++;
    if (surface.downgradeAttempt) surfaceSummary.downgradeAttemptCount++;
    surfaceSummary.reports.push({
      source: entry.source,
      surface: surface.surface,
      isGui: surface.isGui,
      downgradeAttempt: surface.downgradeAttempt,
      declaredPlatform: surface.declaredPlatform || null,
      reason: surface.reason,
    });

    const rootTelemetry = extractNodeTelemetry(doc, 2);
    const visited = new WeakSet();
    const auditedTraceArrays = new WeakSet();
    const commandRecords = [];
    const passedCommandRecords = [];
    const passingScreenshotCandidates = [];
    const hiddenWindowHits = [];
    let hasRuntimeEvidence = false;
    let hasStructuredRuntimeEvidence = false;
    let hasContentIntegrityEvidence = false;

    const recordGarbledFinding = (location, subcode, snippet, recoveredPreview) => {
      contentIntegritySummary.garbledFindingCount++;
      contentIntegritySummary.findings.push({
        source: entry.source,
        location,
        code: subcode,
        snippet,
        ...(recoveredPreview ? { recoveredPreview } : {}),
      });
      pushViolation({
        code: 'RENDERED_TEXT_GARBLED_OR_CORRUPTED',
        subcode,
        severity: 'FAIL',
        source: entry.source,
        location,
        message: `检测到乱码或损坏文本 (${subcode}: ${snippet}${recoveredPreview ? ` -> 疑似原文 "${recoveredPreview}"` : ''})`,
        fixHint: '修复前端/接口/终端编码与渲染链路，确保零乱码、零 \\uFFFD 与零 NaN/undefined 占位文本',
        evidence: { snippet, ...(recoveredPreview ? { recoveredPreview } : {}) },
      });
    };

    const hasNegativeFixtureFlag = (obj) =>
      isPlainObject(obj) &&
      (obj.isNegativeTest === true || obj.expectedGarbled === true || obj.redteamFixture === true);

    const walk = (
      node,
      location,
      inheritedPass,
      ancestorTelemetry,
      parentObj,
      keyName,
      skipGarbledSubtree = false,
      skipEvidenceCredit = false,
    ) => {
      if (!node || typeof node !== 'object') return;
      if (visited.has(node)) return;
      visited.add(node);

      if (Array.isArray(node)) {
        if (QA_TRACE_ARRAY_KEY_RE.test(keyName || '')) {
          if (inheritedPass && hasRealRuntimeTraceSamples(node, parentObj)) {
            hasRuntimeEvidence = true;
            hasStructuredRuntimeEvidence = true;
          }
          if (!auditedTraceArrays.has(node)) {
            auditedTraceArrays.add(node);
            auditTraceSequence({ arr: node, parentNode: parentObj, source: entry.source, location, cfg, pushViolation });
          }
        }
        const isUiArr = QA_UI_TEXT_FIELD_RE.test(keyName || '');
        const isShotArr = QA_SCREENSHOT_ARR_KEYS.has(keyName || '');
        const isContentSamplesArr = QA_CONTENT_SAMPLES_ARR_KEYS.has(keyName || '');
        for (let i = 0; i < node.length; i++) {
          const el = node[i];
          const elLoc = `${location}[${i}]`;
          if (typeof el === 'string') {
            if (!skipGarbledSubtree && !QA_CORRUPTION_SKIP_KEYS.has(keyName || '')) {
              const cor = detectTextCorruption(el, { isUiTextField: isUiArr });
              if (!cor.ok) {
                for (const f of cor.findings) recordGarbledFinding(elLoc, f.code, f.snippet, f.recoveredPreview);
              }
            }
            if (!skipEvidenceCredit && !skipGarbledSubtree) {
              if (inheritedPass && isShotArr && isNonPlaceholderString(el)) {
                passingScreenshotCandidates.push({ path: el.trim(), location: elLoc });
              }
              if (inheritedPass && isContentSamplesArr && isNonPlaceholderString(el)) {
                hasContentIntegrityEvidence = true;
              }
            }
          } else if (el && typeof el === 'object') {
            const elIsNegative = hasNegativeFixtureFlag(el);
            if (!skipEvidenceCredit && !skipGarbledSubtree && !elIsNegative) {
              if (inheritedPass && isContentSamplesArr && isPlainObject(el)) {
                const txt = el.text ?? el.renderedText ?? el.visibleText ?? el.uiText ?? el.sample ?? el.value;
                if (isNonPlaceholderString(txt) && el.ok !== false) hasContentIntegrityEvidence = true;
              }
              if (inheritedPass && isShotArr && isPlainObject(el) && el.ok !== false && !QA_FAIL_OR_SKIP_STATUS_RE.test(String(el.status || ''))) {
                const sp = el.path ?? el.screenshot ?? el.screenshotPath ?? el.shot ?? el.file ?? el.filePath ?? el.imagePath;
                if (isNonPlaceholderString(sp)) {
                  passingScreenshotCandidates.push({ path: sp.trim(), location: elLoc });
                }
              }
            }
            walk(el, elLoc, inheritedPass, ancestorTelemetry, node, keyName, skipGarbledSubtree, skipEvidenceCredit);
          }
        }
        return;
      }

      const isContentAuditNode = QA_CONTENT_AUDIT_OBJ_KEYS.has(keyName || '');
      const hasNodeNegativeFlag = location !== 'root' && hasNegativeFixtureFlag(node);
      const isNegativeFixtureNode = hasNodeNegativeFlag && !isContentAuditNode;
      const nextSkipGarbled = skipGarbledSubtree || isNegativeFixtureNode;
      const nextSkipEvidence = skipEvidenceCredit || hasNodeNegativeFlag;

      const claimedPass = resolveNodeClaimedPass(node, inheritedPass);
      const nodeNotExecuted =
        node.skipped === true ||
        node.isSkipped === true ||
        node.bypassed === true ||
        node.executed === false ||
        node.ran === false ||
        node.tested === false;
      const canCreditRuntime = claimedPass && !nodeNotExecuted;

      for (const cmdItem of extractCommandStringsFromNode(node, location)) {
        const skipHit = detectCliSkipFilter(cmdItem.command);
        if (skipHit) {
          pushViolation({
            code: 'CLI_SKIP_FILTER_IN_ACCEPTANCE',
            subcode: 'CLI_SKIP_FILTER_DETECTED',
            severity: 'FAIL',
            source: entry.source,
            location: cmdItem.location,
            message: `验收报告命令中包含跳测过滤参数 (${skipHit.matched})，禁止在验收阶段跳过用例`,
            fixHint: '移除 --skip / --ignore / --deselect / -x test / -k "not ..." 等跳过参数后重跑完整验收',
            evidence: { command: cmdItem.command, matched: skipHit.matched },
          });
        }
        if (canCreditRuntime && GUI_HEADLESS_CMD_RE.test(cmdItem.command)) {
          hiddenWindowHits.push({ location: cmdItem.location, signal: cmdItem.command });
        }
        const kind = classifyAcceptanceCommand(cmdItem.command);
        const rec = { ...cmdItem, kind, credited: canCreditRuntime };
        commandRecords.push(rec);
        if (canCreditRuntime) {
          passedCommandRecords.push(rec);
          if (kind === 'RUNTIME_PROBE') {
            hasRuntimeEvidence = true;
          }
        }
      }

      if (canCreditRuntime) {
        if (node.headless === true) hiddenWindowHits.push({ location: `${location}.headless`, signal: 'headless=true' });
        if (node.windowVisible === false) hiddenWindowHits.push({ location: `${location}.windowVisible`, signal: 'windowVisible=false' });
        if (node.windowHidden === true) hiddenWindowHits.push({ location: `${location}.windowHidden`, signal: 'windowHidden=true' });
        if (node.offscreen === true) hiddenWindowHits.push({ location: `${location}.offscreen`, signal: 'offscreen=true' });
        if (node.minimized === true) hiddenWindowHits.push({ location: `${location}.minimized`, signal: 'minimized=true' });

        if (!nextSkipGarbled && !nextSkipEvidence) {
          for (const sk of QA_SCREENSHOT_STR_KEYS) {
            const val = node[sk];
            if (isNonPlaceholderString(val)) {
              passingScreenshotCandidates.push({ path: val.trim(), location: `${location}.${sk}` });
            } else if (
              isPlainObject(val) &&
              !hasNegativeFixtureFlag(val) &&
              val.ok !== false &&
              !QA_FAIL_OR_SKIP_STATUS_RE.test(String(val.status || ''))
            ) {
              const nested = val.path ?? val.file ?? val.filePath ?? val.relPath ?? val.absPath;
              if (isNonPlaceholderString(nested)) {
                passingScreenshotCandidates.push({ path: nested.trim(), location: `${location}.${sk}` });
              }
            }
          }

          for (const ck of QA_CONTENT_AUDIT_OBJ_KEYS) {
            const auditObj = node[ck];
            if (isPlainObject(auditObj) && !hasNegativeFixtureFlag(auditObj) && auditObj.ok !== false) {
              const cnt = pickFirstFiniteNumber(auditObj, ['checkedCount', 'sampledCount', 'textsChecked', 'totalChecked', 'sampleCount']);
              const gc = pickFirstFiniteNumber(auditObj, ['garbledCount', 'corruptedTextCount', 'mojibakeCount']);
              const sampleArr = Array.isArray(auditObj.samples) ? auditObj.samples : Array.isArray(auditObj.texts) ? auditObj.texts : null;
              const hasValidSampleArr = Boolean(sampleArr && sampleArr.some((x) => (typeof x === 'string' ? isNonPlaceholderString(x) : isPlainObject(x))));
              if (((cnt !== null && cnt > 0) || hasValidSampleArr) && (gc === null || gc === 0)) {
                hasContentIntegrityEvidence = true;
              }
            }
          }
          for (const tk of QA_STEP_UI_TEXT_KEYS) {
            if (isNonPlaceholderString(node[tk])) {
              hasContentIntegrityEvidence = true;
              break;
            }
          }
        }

        for (const gk of ['garbledCount', 'corruptedTextCount', 'mojibakeCount']) {
          if (typeof node[gk] === 'number' && Number.isFinite(node[gk]) && node[gk] > 0) {
            recordGarbledFinding(`${location}.${gk}`, 'EXPLICIT_GARBLED_COUNT_POSITIVE', `${gk}=${node[gk]}`);
          }
        }

        for (const evKey of ['runtimeEvidence', 'runtimeProof', 'deviceEvidence']) {
          if (hasPositiveRuntimeEvidenceObject(node[evKey])) {
            hasRuntimeEvidence = true;
            hasStructuredRuntimeEvidence = true;
            break;
          }
        }
        if (!hasStructuredRuntimeEvidence) {
          if (hasPositiveViewportOrGfxMetric(node)) {
            hasRuntimeEvidence = true;
            hasStructuredRuntimeEvidence = true;
          } else {
            for (const [k, v] of Object.entries(node)) {
              if (RUNTIME_TELEMETRY_POS_KEYS.has(k) && typeof v === 'number' && Number.isFinite(v) && v > 0) {
                hasRuntimeEvidence = true;
                hasStructuredRuntimeEvidence = true;
                break;
              }
              if (ANDROID_DEVICE_ID_KEYS.has(k) && isNonPlaceholderString(v)) {
                hasRuntimeEvidence = true;
                hasStructuredRuntimeEvidence = true;
                break;
              }
            }
          }
        }
      }

      if (!nextSkipGarbled) {
        for (const [k, v] of Object.entries(node)) {
          if (typeof v !== 'string' || !v) continue;
          if (QA_CORRUPTION_SKIP_KEYS.has(k)) continue;
          const isUiField = QA_UI_TEXT_FIELD_RE.test(k);
          const cor = detectTextCorruption(v, { isUiTextField: isUiField });
          if (!cor.ok) {
            for (const f of cor.findings) {
              recordGarbledFinding(`${location}.${k}`, f.code, f.snippet, f.recoveredPreview);
            }
          }
        }
      }

      const localTelemetry = extractNodeTelemetry(node, 1);
      const effectiveTelemetry = localTelemetry.hasPositiveField
        ? localTelemetry
        : ancestorTelemetry.hasPositiveField
          ? ancestorTelemetry
          : rootTelemetry;

      let ratioViolationHit = false;
      for (const [k, v] of Object.entries(node)) {
        if (QA_UNRESOLVED_RATIO_KEY_RE.test(k) && typeof v === 'number' && Number.isFinite(v) && v > cfg.maxUnresolvedRatio) {
          ratioViolationHit = true;
          pushViolation({
            code: 'TELEMETRY_BLIND',
            subcode: 'HIGH_UNRESOLVED_RATIO',
            source: entry.source,
            location: `${location}.${k}`,
            message: `遥测未解析占比过高 (${(v * 100).toFixed(1)}% > ${(cfg.maxUnresolvedRatio * 100).toFixed(1)}%)`,
            fixHint: '修复探针抓包/日志解析规则，将未解析事件占比压低至阈值以下',
            evidence: { field: k, ratio: v, maxUnresolvedRatio: cfg.maxUnresolvedRatio },
          });
        }
      }

      if (!ratioViolationHit) {
        let unresolvedCnt = null;
        let resolvedCnt = 0;
        for (const [k, v] of Object.entries(node)) {
          if (QA_UNRESOLVED_COUNT_KEY_RE.test(k) && typeof v === 'number' && Number.isFinite(v)) {
            unresolvedCnt = (unresolvedCnt ?? 0) + v;
          }
          if (QA_RESOLVED_COUNT_KEY_RE.test(k) && typeof v === 'number' && Number.isFinite(v)) {
            resolvedCnt += v;
          }
        }
        if (unresolvedCnt !== null && unresolvedCnt > 0) {
          const obsBase = localTelemetry.hasPositiveField && localTelemetry.maxPositiveCount > 0 ? localTelemetry.maxPositiveCount : 0;
          const denom = Math.max(obsBase, unresolvedCnt + resolvedCnt);
          if (denom > 0 && unresolvedCnt / denom > cfg.maxUnresolvedRatio) {
            pushViolation({
              code: 'TELEMETRY_BLIND',
              subcode: 'HIGH_UNRESOLVED_RATIO',
              source: entry.source,
              location,
              message: `未解析事件占比 ${((unresolvedCnt / denom) * 100).toFixed(1)}% 超过阈值 ${(cfg.maxUnresolvedRatio * 100).toFixed(1)}%`,
              fixHint: '核查探针解析格式与过滤规则，避免大量事件丢失导致负向断言失真',
              evidence: { unresolvedCount: unresolvedCnt, denom, ratio: Number((unresolvedCnt / denom).toFixed(4)), maxUnresolvedRatio: cfg.maxUnresolvedRatio },
            });
          }
        }
      }

      const negNetKeys = detectNegativeNetworkAssertion(node);
      if (negNetKeys.length > 0) {
        if (!effectiveTelemetry.hasPositiveField || effectiveTelemetry.maxPositiveCount <= 0) {
          pushViolation({
            code: 'TELEMETRY_BLIND',
            subcode: 'NO_POSITIVE_BASELINE',
            source: entry.source,
            location,
            message: `存在负向网络/轮询断言 (${negNetKeys.join(', ')})，但缺少有效正向观测基线 (>0)`,
            fixHint: '记录并硬断言 totalBackendReqs / totalObserved > 0，确认探针能真实观测到正常流量后再做零偷连/上限断言',
            evidence: { negativeKeys: negNetKeys, observedBaseline: effectiveTelemetry.hasPositiveField ? effectiveTelemetry.maxPositiveCount : null },
          });
        }
      }

      if (claimedPass) {
        const skipReasons = [];
        for (const k of ['skipped', 'isSkipped', 'bypassed']) {
          if (node[k] === true) skipReasons.push(`${k}=true`);
        }
        for (const k of ['tested', 'executed', 'ran', 'asserted', 'verified', 'preconditionMet', 'preconditionsMet']) {
          if (node[k] === false) skipReasons.push(`${k}=false`);
        }
        for (const k of ['found', 'present', 'exists', 'targetPresent', 'targetFound', 'elementFound', 'hadTarget', 'hasTarget']) {
          if (node[k] === false) skipReasons.push(`${k}=false`);
        }
        for (const [k, v] of Object.entries(node)) {
          if (v === false && /^(?:had|has)[A-Z_][A-Za-z0-9_]*$/.test(k) && !QA_NEGATIVE_EVENT_HAD_HAS_RE.test(k) && k !== 'hadTarget' && k !== 'hasTarget') {
            skipReasons.push(`${k}=false`);
          }
        }
        const allowZeroTargets = node.allowZeroTargets === true || node.expectedTargets === 0;
        if (!allowZeroTargets) {
          for (const [k, v] of Object.entries(node)) {
            if (QA_PRECONDITION_ZERO_COUNT_KEY_RE.test(k) && v === 0) {
              skipReasons.push(`${k}=0`);
            }
          }
        }
        if (node.count === 0 && node.allowZero !== true && !allowZeroTargets && node.expectedCount !== 0 && node.expected !== 0) {
          const desc = getNodeDescriptorText(node);
          const hasTargetSemantic =
            Boolean(node.target || node.selector || node.action || node.element || node.locator || node.button || node.control) ||
            (Boolean(desc) && !QA_NEGATIVE_COUNT_LABEL_RE.test(desc));
          if (hasTargetSemantic) skipReasons.push('count=0');
        }
        if (node.allowSkipped !== true) {
          if (typeof node.skippedCount === 'number' && node.skippedCount > 0) skipReasons.push(`skippedCount=${node.skippedCount}`);
          if (typeof node.skippedSteps === 'number' && node.skippedSteps > 0) skipReasons.push(`skippedSteps=${node.skippedSteps}`);
        }
        if (skipReasons.length > 0) {
          pushViolation({
            code: 'PRECONDITION_SKIP_FAKE_GREEN',
            subcode: 'PRECONDITION_MISSING_OR_SKIPPED',
            source: entry.source,
            location,
            message: `节点宣称通过，但存在前置缺失或静默跳过信号 (${skipReasons.join(', ')})`,
            fixHint: '前置元素/条件不满足时必须直接置为 FAIL 并中止该用例，严禁静默跳过记 PASS',
            evidence: { skipReasons },
          });
        }

        const legalShortHistory =
          (node.atStart === true || node.reachedStart === true || node.expectedShortHistory === true) &&
          node.prematureAtStart !== true;
        if (node.underfilled === true || node.viewportUnderfilled === true || node.prematureAtStart === true) {
          pushViolation({
            code: 'VIEWPORT_OR_COVERAGE_UNDERFILLED',
            subcode: node.prematureAtStart === true ? 'PREMATURE_AT_START' : 'EXPLICIT_UNDERFILLED_FLAG',
            source: entry.source,
            location,
            message: '节点宣称通过，但标记了视口欠充或过早触顶信号',
            fixHint: '核查首屏/分页预取容量与边界判定，确保铺满真实视口后再判定通过',
            evidence: {
              underfilled: node.underfilled,
              viewportUnderfilled: node.viewportUnderfilled,
              prematureAtStart: node.prematureAtStart,
            },
          });
        } else {
          if (
            typeof node.leftBlankRatio === 'number' &&
            Number.isFinite(node.leftBlankRatio) &&
            node.leftBlankRatio > cfg.maxLeftBlankRatio &&
            !legalShortHistory
          ) {
            pushViolation({
              code: 'VIEWPORT_OR_COVERAGE_UNDERFILLED',
              subcode: 'LEFT_BLANK_RATIO_EXCEEDED',
              source: entry.source,
              location: `${location}.leftBlankRatio`,
              message: `视口左侧留白比例 (${(node.leftBlankRatio * 100).toFixed(1)}%) 超出上限 (${(cfg.maxLeftBlankRatio * 100).toFixed(1)}%) 且未合法到顶`,
              fixHint: '补足首屏/切换周期后的历史拉取条数，确保视口铺满无大面积左留白',
              evidence: { leftBlankRatio: node.leftBlankRatio, maxLeftBlankRatio: cfg.maxLeftBlankRatio },
            });
          }
          if (
            typeof node.filledRatio === 'number' &&
            Number.isFinite(node.filledRatio) &&
            node.filledRatio < cfg.minFilledRatio &&
            !legalShortHistory
          ) {
            pushViolation({
              code: 'VIEWPORT_OR_COVERAGE_UNDERFILLED',
              subcode: 'FILLED_RATIO_BELOW_MIN',
              source: entry.source,
              location: `${location}.filledRatio`,
              message: `视口铺满比例 (${(node.filledRatio * 100).toFixed(1)}%) 低于最低要求 (${(cfg.minFilledRatio * 100).toFixed(1)}%) 且未合法到顶`,
              fixHint: '确保首屏和连续翻页后的可见区铺满率达到阈值，非极短样本严禁欠充放行',
              evidence: { filledRatio: node.filledRatio, minFilledRatio: cfg.minFilledRatio },
            });
          }
        }

        const exemptionFlags = [];
        for (const ek of [
          'allowColdMask',
          'allowMask',
          'maskExempted',
          'failureExempted',
          'exempted',
          'bypassedGate',
          'gateBypassed',
          'allowFailure',
          'ignoreFailure',
          'coldMaskExempted',
          'allowHeadlessCi',
          'skipVisualCheck',
          'ignoreGarbled',
        ]) {
          if (node[ek] === true) exemptionFlags.push(`${ek}=true`);
        }
        if (exemptionFlags.length > 0) {
          pushViolation({
            code: 'EXEMPTION_BACKDOOR_USED',
            subcode: 'EXEMPTION_FLAG_ENABLED',
            source: entry.source,
            location,
            message: `节点宣称通过，但启用了放水豁免开关 (${exemptionFlags.join(', ')})`,
            fixHint: '删除验收脚本或报告中的豁免后门开关，禁止自我豁免视觉/乱码/遮罩门禁',
            evidence: { exemptionFlags },
          });
        }
        const unexpectedMask =
          ((typeof node.maskDelta === 'number' && Number.isFinite(node.maskDelta) && node.maskDelta > 0) ||
            node.maskVisible === true ||
            node.coldMaskVisible === true) &&
          node.expectedMaskVisible !== true;
        if (unexpectedMask) {
          pushViolation({
            code: 'EXEMPTION_BACKDOOR_USED',
            subcode: 'UNEXPECTED_MASK_VISIBLE',
            source: entry.source,
            location,
            message: '节点宣称通过，但检测到非预期遮罩闪烁/暴露 (maskDelta > 0 或 maskVisible/coldMaskVisible)',
            fixHint: '根治异常加载遮罩弹出问题，严禁将出现遮罩的场景标记为 PASS',
            evidence: {
              maskDelta: node.maskDelta,
              maskVisible: node.maskVisible,
              coldMaskVisible: node.coldMaskVisible,
            },
          });
        }
      }

      const descText = getNodeDescriptorText(node);
      const isExplicitSingleStep =
        node.singleStep === true || node.plannedPans === 1 || node.expectedSteps === 1 || node.totalPans === 1;
      const hasContinuousName = Boolean(descText) && QA_CONTINUOUS_ACTION_TEXT_RE.test(descText) && !isExplicitSingleStep;
      const explicitMultiStepCount = pickFirstFiniteNumber(node, ['plannedPans', 'expectedSteps', 'totalPans', 'dragCount', 'scrollCount']);
      const genericMultiStepCount = pickFirstFiniteNumber(node, ['pans', 'steps', 'iterations', 'rounds']);
      const hasTopLevelCaseArray =
        Array.isArray(node.steps) || Array.isArray(node.checks) || Array.isArray(node.cases) || Array.isArray(node.scenarios) || Array.isArray(node.tests);
      const hasMultiStepDecl =
        (explicitMultiStepCount !== null && explicitMultiStepCount > 1) ||
        (genericMultiStepCount !== null && genericMultiStepCount > 1 && !hasTopLevelCaseArray);
      const hasStartEndPair =
        (node.startEarliest !== undefined && node.endEarliest !== undefined) ||
        (node.startBars !== undefined && node.endBars !== undefined) ||
        (node.startOffset !== undefined && node.endOffset !== undefined);
      const rangeKeys = Object.entries(node)
        .filter(([k, v]) => isRangeLiteralValue(k, v))
        .map(([k, v]) => `${k}=${v}`);
      const hasMinMax = hasMinMaxAggregatePair(node);
      const isContinuousNode = hasContinuousName || hasMultiStepDecl || hasStartEndPair || rangeKeys.length > 0 || hasMinMax;

      if (isContinuousNode) {
        const traceRef = findTraceArrayOnNode(node);
        if (!traceRef) {
          pushViolation({
            code: 'BLACKBOX_AGGREGATE_ONLY',
            subcode: 'MISSING_TRACE_ARRAY',
            source: entry.source,
            location,
            message: '连续交互/多步场景仅报汇总区间或起止值，缺少逐屏/逐步过程轨迹数组',
            fixHint: '补充 perPan / perStep / samples 逐帧轨迹数组并记录每步状态推进与耗时',
            evidence: { hasContinuousName, hasMultiStepDecl, hasStartEndPair, rangeKeys, hasMinMax },
          });
        } else if (traceRef.arr.length === 0) {
          pushViolation({
            code: 'BLACKBOX_AGGREGATE_ONLY',
            subcode: 'EMPTY_TRACE_ARRAY',
            source: entry.source,
            location: `${location}.${traceRef.key}`,
            message: `连续交互轨迹数组 (${traceRef.key}) 为空`,
            fixHint: '记录实际执行的每一步轨迹样本，禁止输出空数组',
            evidence: { traceKey: traceRef.key },
          });
        } else {
          const expectedLen = explicitMultiStepCount ?? (genericMultiStepCount !== null && genericMultiStepCount > 1 ? genericMultiStepCount : null);
          if (expectedLen !== null && traceRef.arr.length < expectedLen) {
            const lastItem = traceRef.arr[traceRef.arr.length - 1];
            const minBaseline =
              typeof node.minBarsBaseline === 'number' && Number.isFinite(node.minBarsBaseline)
                ? node.minBarsBaseline
                : cfg.minBarsBaseline;
            const lastLoaded = isPlainObject(lastItem)
              ? pickFirstFiniteNumber(lastItem, ['bars', 'barCount', 'loadedCount', 'loadedBars', 'totalBars', 'count', 'itemsCount', 'fetchedCount'])
              : null;
            const lastUnderfilledBoundary =
              lastLoaded !== null &&
              lastLoaded < minBaseline &&
              node.expectedShortHistory !== true &&
              lastItem?.expectedShortHistory !== true;
            const legalBoundaryStop =
              traceRef.arr.length >= 3 &&
              isPlainObject(lastItem) &&
              (lastItem.reachedStart === true || lastItem.reachedEnd === true || lastItem.atBoundary === true) &&
              lastItem.underfilled !== true &&
              lastItem.partialPage !== true &&
              lastItem.truncatedEarly !== true &&
              !lastUnderfilledBoundary;
            if (!legalBoundaryStop) {
              pushViolation({
                code: 'BLACKBOX_AGGREGATE_ONLY',
                subcode: 'TRACE_LENGTH_MISMATCH',
                source: entry.source,
                location: `${location}.${traceRef.key}`,
                message: `过程轨迹步数 (${traceRef.arr.length}) 少于声明步数 (${expectedLen}) 且未合法到顶`,
                fixHint: '补全全部计划步数的逐屏轨迹记录，若中途提前结束须明确失败原因',
                evidence: { traceKey: traceRef.key, actualLength: traceRef.arr.length, expectedLength: expectedLen },
              });
            }
          }
          if (!auditedTraceArrays.has(traceRef.arr)) {
            auditedTraceArrays.add(traceRef.arr);
            auditTraceSequence({
              arr: traceRef.arr,
              parentNode: node,
              source: entry.source,
              location: `${location}.${traceRef.key}`,
              cfg,
              pushViolation,
            });
          }
        }
      }

      let actualWindowMs = pickFirstFiniteNumber(node, QA_WINDOW_ACTUAL_KEYS);
      if (actualWindowMs === null && typeof node.sampleIntervalMs === 'number' && Number.isFinite(node.sampleIntervalMs) && node.sampleIntervalMs > 0) {
        const cnt =
          typeof node.sampleCount === 'number' && Number.isFinite(node.sampleCount)
            ? node.sampleCount
            : Array.isArray(node.samples)
              ? node.samples.length
              : Array.isArray(node.frames)
                ? node.frames.length
                : Array.isArray(node.trace)
                  ? node.trace.length
                  : null;
        if (cnt !== null) actualWindowMs = node.sampleIntervalMs * cnt;
      }
      let requiredDelayMs = null;
      for (const k of QA_WINDOW_REQUIRED_KEYS) {
        if (typeof node[k] === 'number' && Number.isFinite(node[k]) && node[k] > 0) {
          requiredDelayMs = requiredDelayMs === null ? node[k] : Math.max(requiredDelayMs, node[k]);
        }
      }
      if (claimedPass && actualWindowMs !== null && requiredDelayMs !== null && actualWindowMs < requiredDelayMs) {
        pushViolation({
          code: 'SAMPLING_WINDOW_TOO_SHORT',
          subcode: 'WINDOW_SHORTER_THAN_DELAY',
          source: entry.source,
          location,
          message: `观测采样窗口 (${actualWindowMs}ms) 短于目标 UI/防抖延迟 (${requiredDelayMs}ms)`,
          fixHint: '延长持续观测窗口至大于 UI 延迟/防抖阈值（建议 >= 2x 延迟）后再判定结果',
          evidence: { actualWindowMs, requiredDelayMs },
        });
      }
      if (claimedPass && (node.earlyBreak === true || node.stoppedEarly === true || node.abortedSampling === true || node.windowTruncated === true)) {
        pushViolation({
          code: 'SAMPLING_WINDOW_TOO_SHORT',
          subcode: 'EARLY_BREAK_FLAG',
          source: entry.source,
          location,
          message: '采样过程存在提前早退/窗口截断标记却仍宣称通过',
          fixHint: '移除固定次早退 break，确保跑满完整观测窗口后再产出结论',
          evidence: {
            earlyBreak: node.earlyBreak,
            stoppedEarly: node.stoppedEarly,
            abortedSampling: node.abortedSampling,
            windowTruncated: node.windowTruncated,
          },
        });
      }
      const reqSamples = pickFirstFiniteNumber(node, ['minSamples', 'expectedSamples']);
      if (claimedPass && reqSamples !== null && reqSamples > 0) {
        const actualSamples =
          typeof node.sampleCount === 'number' && Number.isFinite(node.sampleCount)
            ? node.sampleCount
            : Array.isArray(node.samples)
              ? node.samples.length
              : Array.isArray(node.frames)
                ? node.frames.length
                : Array.isArray(node.trace)
                  ? node.trace.length
                  : null;
        if (actualSamples !== null && actualSamples < reqSamples) {
          pushViolation({
            code: 'SAMPLING_WINDOW_TOO_SHORT',
            subcode: 'INSUFFICIENT_SAMPLES',
            source: entry.source,
            location,
            message: `有效采样帧数 (${actualSamples}) 低于最低要求 (${reqSamples})`,
            fixHint: '采集足够帧数后再做稳定性或抖动判定',
            evidence: { actualSamples, requiredSamples: reqSamples },
          });
        }
      }

      for (const [k, v] of Object.entries(node)) {
        if (v && typeof v === 'object') {
          walk(v, `${location}.${k}`, claimedPass, effectiveTelemetry, node, k, nextSkipGarbled, nextSkipEvidence);
        }
      }
    };

    walk(doc, 'root', resolveNodeClaimedPass(doc, false), rootTelemetry, null, '', false, false);

    const rootExplicitlyFailed = isQaReportExplicitlyFailed(doc);

    const linkedRawPaths = [];
    if (isPlainObject(doc)) {
      if (Array.isArray(doc.qaReportPaths)) {
        for (const p of doc.qaReportPaths) {
          if (typeof p === 'string' && p.trim()) linkedRawPaths.push(p.trim());
        }
      }
      for (const k of ['qaReportPath', 'reportPath']) {
        if (typeof doc[k] === 'string' && doc[k].trim()) linkedRawPaths.push(doc[k].trim());
      }
    }
    let linkedAuditResult = null;
    if (!rootExplicitlyFailed && linkedRawPaths.length > 0) {
      const baseDir = projectDir ? resolve(projectDir) : entry.kind === 'file' ? dirname(resolve(entry.source)) : process.cwd();
      const visitedLinked = options?._visitedPaths instanceof Set ? options._visitedPaths : new Set();
      const selfKey = entry.kind === 'file' ? normalizePathKey(entry.source) : '';
      const nextVisited = new Set(visitedLinked);
      if (selfKey) nextVisited.add(selfKey);
      const resolvedLinked = [...new Set(linkedRawPaths.map((p) => (isAbsolute(p) ? resolve(p) : resolve(baseDir, p))))];

      let linkedOk = resolvedLinked.length > 0;
      for (const lp of resolvedLinked) {
        if (nextVisited.has(normalizePathKey(lp))) {
          linkedOk = false;
          pushViolation({
            code: 'UNIT_ONLY_FAKE_QA_REPORT',
            subcode: 'LINKED_QA_REPORT_CYCLE',
            severity: 'FAIL',
            source: entry.source,
            location: 'root.qaReportPaths',
            message: `外链 QA 报告存在循环引用: ${lp}`,
            fixHint: '引用真实独立的 QA 验收报告文件，禁止自引用或循环引用',
            evidence: { path: lp },
          });
          continue;
        }
        if (!existsSync(lp)) {
          linkedOk = false;
          pushViolation({
            code: 'QA_REPORT_UNREADABLE_OR_INVALID_JSON',
            subcode: 'LINKED_QA_REPORT_MISSING',
            severity: 'FAIL',
            source: entry.source,
            location: 'root.qaReportPaths',
            message: `外链 QA 报告文件不存在: ${lp}`,
            fixHint: '确保 qaReportPaths 中所有 QA 报告已由真实机器人生成落盘',
            evidence: { path: lp },
          });
          continue;
        }
        let linkedDoc;
        try {
          linkedDoc = JSON.parse(readFileSync(lp, 'utf8'));
        } catch {
          linkedOk = false;
          pushViolation({
            code: 'QA_REPORT_UNREADABLE_OR_INVALID_JSON',
            subcode: 'LINKED_QA_REPORT_INVALID_JSON',
            severity: 'FAIL',
            source: entry.source,
            location: 'root.qaReportPaths',
            message: `外链 QA 报告 JSON 解析失败: ${lp}`,
            fixHint: '修复外链 QA 报告输出为合法 JSON 对象',
            evidence: { path: lp },
          });
          continue;
        }
        if (isQaReportExplicitlyFailed(linkedDoc)) {
          linkedOk = false;
          pushViolation({
            code: 'UNIT_ONLY_FAKE_QA_REPORT',
            subcode: 'LINKED_QA_REPORT_NOT_PASSED',
            severity: 'FAIL',
            source: entry.source,
            location: 'root.qaReportPaths',
            message: `外层报告宣称通过，但外链 QA 报告处于失败/未通过态: ${lp}`,
            fixHint: '修通失败用例并重新生成通过态 QA 报告后再签发外层回执',
            evidence: { path: lp, ok: linkedDoc.ok, status: linkedDoc.status },
          });
        }
      }

      if (linkedOk) {
        const linkedAudit = auditQaReport({
          reportPaths: resolvedLinked,
          projectDir: projectDir || baseDir,
          auditDir,
          options: { ...options, requireStructuredRuntimeEvidence: true, _visitedPaths: nextVisited },
        });
        if (!linkedAudit.ok || linkedAudit.violationCount > 0) {
          linkedOk = false;
          pushViolation({
            code: 'UNIT_ONLY_FAKE_QA_REPORT',
            subcode: 'LINKED_QA_REPORT_AUDIT_FAILED',
            severity: 'FAIL',
            source: entry.source,
            location: 'root.qaReportPaths',
            message: `外链 QA 报告未通过严格运行态审计 (${Object.keys(linkedAudit.summaryByCode).join(', ') || linkedAudit.code})`,
            fixHint: '确保所有外链 QA 报告包含真实结构化运行态证据且 0 违规',
            evidence: { paths: resolvedLinked, summaryByCode: linkedAudit.summaryByCode },
          });
        } else {
          linkedAuditResult = linkedAudit;
        }
      }

      if (linkedOk && !hasRuntimeEvidence) {
        const hasValidNonShellCmd =
          passedCommandRecords.length > 0 &&
          passedCommandRecords.every((c) => c.kind !== 'STATIC_OR_UNIT' && !NOOP_SHELL_CMD_RE.test(c.command));
        if (hasValidNonShellCmd) {
          hasRuntimeEvidence = true;
          hasStructuredRuntimeEvidence = true;
        }
      }
    }

    if (surface.isGui && !rootExplicitlyFailed) {
      if (surface.downgradeAttempt) {
        pushViolation({
          code: 'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE',
          subcode: 'GUI_PLATFORM_DISGUISED_AS_CLI',
          severity: 'FAIL',
          source: entry.source,
          location: 'root.platform',
          message: `GUI 项目或含视觉信号的报告试图降级伪装为非 GUI 平台 (${surface.declaredPlatform || 'cli'})`,
          fixHint: '禁止将 GUI 验收降级为 CLI/Server/Headless 绕过真窗与截图审计',
          evidence: {
            declaredPlatform: surface.declaredPlatform,
            projectGuiPlatforms: surface.projectGuiPlatforms,
            reportGuiSignals: surface.reportGuiSignals.slice(0, 8),
          },
        });
      }

      if (hiddenWindowHits.length > 0 && !cfg.allowHeadlessCi) {
        pushViolation({
          code: 'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE',
          subcode: 'HEADLESS_OR_HIDDEN_WINDOW_FORBIDDEN',
          severity: 'FAIL',
          source: entry.source,
          location: hiddenWindowHits[0].location,
          message: `GUI 验收严禁后台盲跑/隐藏窗口 (${hiddenWindowHits.map((h) => h.signal).slice(0, 3).join(', ')})`,
          fixHint: '以真实可见桌面/浏览器窗口运行验收机器人并抓拍通过态真图（仅 CI 显式传 --allow-headless-ci 时例外）',
          evidence: { hiddenWindowHits: hiddenWindowHits.slice(0, 5) },
        });
      }

      const uniqueShots = [];
      const seenShotPaths = new Set();
      for (const cand of passingScreenshotCandidates) {
        const key = process.platform === 'win32' ? cand.path.toLowerCase() : cand.path;
        if (seenShotPaths.has(key)) continue;
        seenShotPaths.add(key);
        uniqueShots.push(cand);
      }

      const linkedProvidesVisual =
        Boolean(linkedAuditResult) &&
        uniqueShots.length === 0 &&
        (linkedAuditResult.visualSummary?.validScreenshots || 0) >= cfg.minPassingScreenshots;
      const linkedProvidesContent =
        Boolean(linkedAuditResult) &&
        !hasContentIntegrityEvidence &&
        (linkedAuditResult.contentIntegritySummary?.auditedGuiReports || 0) > 0 &&
        (linkedAuditResult.contentIntegritySummary?.unauditedGuiReports || 0) === 0;

      if (linkedProvidesVisual) {
        visualSummary.totalReferencedScreenshots += linkedAuditResult.visualSummary.totalReferencedScreenshots;
        visualSummary.validScreenshots += linkedAuditResult.visualSummary.validScreenshots;
        for (const img of linkedAuditResult.visualSummary.verifiedImages || []) {
          visualSummary.verifiedImages.push(img);
        }
      } else {
        visualSummary.totalReferencedScreenshots += uniqueShots.length;
        if (uniqueShots.length < cfg.minPassingScreenshots) {
          pushViolation({
            code: 'GUI_BLIND_RUN_NO_VISUAL_EVIDENCE',
            subcode: 'NO_PASSING_SCREENSHOT_FOUND',
            severity: 'FAIL',
            source: entry.source,
            location: 'root',
            message: `GUI 验收通过态真图不足 (${uniqueShots.length} < ${cfg.minPassingScreenshots})，严禁无图盲测签发 PASS`,
            fixHint: '在每个关键通过态步骤真实截屏落盘（PNG/JPEG/WebP），并在报告中写入真实截图路径',
            evidence: { foundPassingScreenshots: uniqueShots.length, minPassingScreenshots: cfg.minPassingScreenshots },
          });
        } else {
          const shotAllowedRoots = [];
          if (projectDir) shotAllowedRoots.push(resolve(projectDir));
          if (entry.kind === 'file') shotAllowedRoots.push(dirname(resolve(entry.source)));
          for (const shot of uniqueShots) {
            const baseDir = resolveScreenshotBaseDir(shot.path, entry, projectDir);
            const img = inspectImageFileSync(shot.path, {
              baseDir,
              allowedRoots: shotAllowedRoots,
              minWidth: cfg.minScreenshotWidth,
              minHeight: cfg.minScreenshotHeight,
            });
            if (img.ok) {
              visualSummary.validScreenshots++;
              visualSummary.verifiedImages.push({
                source: entry.source,
                location: shot.location,
                absPath: img.absPath,
                relPath: img.relPath,
                sha256: img.sha256,
                format: img.format,
                width: img.width,
                height: img.height,
                bytes: img.bytes,
                pixelStats: img.pixelStats,
              });
            } else if (img.code === 'DEGENERATE_FULLY_TRANSPARENT' || img.code === 'DEGENERATE_SOLID_OR_BLANK_IMAGE') {
              visualSummary.degenerateScreenshots++;
              pushViolation({
                code: 'SCREENSHOT_DEGENERATE_BLANK_OR_SOLID',
                subcode: img.code,
                severity: 'FAIL',
                source: entry.source,
                location: shot.location,
                message: `通过态截图像素退化（黑屏/白屏/纯色/全透明）: ${img.reason}`,
                fixHint: '核查窗口是否真正渲染完成并位于可见前台，修复黑屏/空白渲染后重新抓拍真图',
                evidence: { path: shot.path, width: img.width, height: img.height, pixelStats: img.pixelStats },
              });
            } else if (img.code === 'RESOLUTION_TOO_SMALL') {
              visualSummary.invalidScreenshots++;
              pushViolation({
                code: 'SCREENSHOT_RESOLUTION_TOO_SMALL',
                subcode: img.code,
                severity: 'FAIL',
                source: entry.source,
                location: shot.location,
                message: `通过态截图分辨率过小: ${img.reason}`,
                fixHint: `确保真实窗口以正常可见尺寸渲染（>= ${cfg.minScreenshotWidth}x${cfg.minScreenshotHeight}）后再截图`,
                evidence: { path: shot.path, width: img.width, height: img.height, minWidth: cfg.minScreenshotWidth, minHeight: cfg.minScreenshotHeight },
              });
            } else {
              visualSummary.invalidScreenshots++;
              pushViolation({
                code: 'SCREENSHOT_FILE_MISSING_OR_INVALID',
                subcode: img.code,
                severity: 'FAIL',
                source: entry.source,
                location: shot.location,
                message: `通过态截图文件缺失或损坏 (${img.code}): ${img.reason}`,
                fixHint: '确认截屏文件真实落盘且为完整未截断的 PNG/JPEG/WebP 图像',
                evidence: { path: shot.path, absPath: img.absPath, code: img.code, bytes: img.bytes },
              });
            }
          }
        }
      }

      if (hasContentIntegrityEvidence || linkedProvidesContent) {
        contentIntegritySummary.auditedGuiReports++;
      } else {
        contentIntegritySummary.unauditedGuiReports++;
        pushViolation({
          code: 'GUI_CONTENT_INTEGRITY_UNAUDITED',
          subcode: 'MISSING_CONTENT_INTEGRITY_EVIDENCE',
          severity: 'FAIL',
          source: entry.source,
          location: 'root',
          message: 'GUI 验收报告缺少可见文本内容完整性审计证据，无法证明界面零乱码',
          fixHint: '在报告中补充 contentIntegrity ({ checkedCount > 0, garbledCount: 0 })、renderedTextSamples/visibleTexts 非空样本数组或通过态步骤 renderedText/visibleText',
          evidence: { surface: surface.surface, declaredPlatform: surface.declaredPlatform || null },
        });
      }
    }

    const requireStructured = options?.requireStructuredRuntimeEvidence === true;
    const effectiveHasRuntime = requireStructured ? hasStructuredRuntimeEvidence : hasRuntimeEvidence;

    if (!rootExplicitlyFailed && !effectiveHasRuntime) {
      const effectiveCmds = passedCommandRecords.length > 0 ? passedCommandRecords : commandRecords;
      const staticOrUnitCmds = effectiveCmds.filter((c) => c.kind === 'STATIC_OR_UNIT');
      const allCmdsStaticOrUnit = effectiveCmds.length > 0 && staticOrUnitCmds.length === effectiveCmds.length;
      const stepNodes = collectReportStepNodes(doc);
      const activeStepNodes = stepNodes.filter(
        (s) =>
          resolveNodeClaimedPass(s, true) &&
          s.skipped !== true &&
          s.isSkipped !== true &&
          s.executed !== false &&
          s.ran !== false,
      );
      const allStepsStaticOrUnit =
        (activeStepNodes.length > 0 && activeStepNodes.every((s) => isStaticOrUnitStepNode(s))) ||
        (stepNodes.length > 0 && stepNodes.every((s) => isStaticOrUnitStepNode(s)));
      const declaredPlatform = isPlainObject(doc) && typeof doc.platform === 'string' ? doc.platform.trim() : '';
      const declaredScope = isPlainObject(doc) && typeof doc.scope === 'string' ? doc.scope.trim() : '';
      const platformNeedsRuntime =
        REAL_RUNTIME_PLATFORM_RE.test(declaredPlatform) || /^full-accept$/i.test(declaredScope) || requireStructured;

      const triggers = [];
      if (allCmdsStaticOrUnit) triggers.push('ALL_COMMANDS_STATIC_OR_UNIT');
      if (allStepsStaticOrUnit) triggers.push('ALL_STEPS_STATIC_OR_UNIT');
      if (platformNeedsRuntime) triggers.push('PLATFORM_REPORT_MISSING_RUNTIME_EVIDENCE');

      if (triggers.length > 0) {
        pushViolation({
          code: 'UNIT_ONLY_FAKE_QA_REPORT',
          subcode: triggers[0],
          severity: 'FAIL',
          source: entry.source,
          location: 'root',
          message: 'QA 验收报告仅包含静态检查/单元测试或缺少真实运行态证据，禁止冒充真机/全功能验收通过',
          fixHint: '运行项目全功能检测机器人并输出包含真实运行态探针命令、runtimeEvidence、非零遥测或逐过程采样轨迹的 QA 报告',
          evidence: {
            triggers,
            totalCommands: commandRecords.length,
            staticOrUnitCommands: staticOrUnitCmds.length,
            stepCount: stepNodes.length,
            declaredPlatform: declaredPlatform || null,
            declaredScope: declaredScope || null,
            sampleCommands: staticOrUnitCmds.slice(0, 5).map((c) => c.command),
          },
        });
      }
    }
  }

  const summaryByCode = summarizeViolationsByCode(violations);
  const inspectPaths = [...new Set(visualSummary.verifiedImages.map((img) => img.absPath))];
  const visualInspectionSummary = {
    required: surfaceSummary.guiReportCount > 0,
    inspectPaths,
    note:
      surfaceSummary.guiReportCount > 0
        ? inspectPaths.length > 0
          ? `共验证 ${inspectPaths.length} 张真实通过态截图，交付前请按门禁 9 用 read_file 目检确认无乱码与布局错位`
          : '未发现合格通过态截图，禁止签发 GUI 验收通过'
        : '非 GUI 表面，无需视觉目检',
  };
  return {
    ok: violations.length === 0,
    code: violations.length === 0 ? 'OK' : 'QA_REPORT_FAKE_GREEN_DETECTED',
    reportCount: sources.length,
    auditedSources,
    violationCount: violations.length,
    violations,
    summaryByCode,
    surfaceSummary,
    visualSummary,
    contentIntegritySummary,
    visualInspectionSummary,
  };
}

export function stripJsCommentsPreserveLines(code, stripStrings = false) {
  const src = String(code ?? '');
  const len = src.length;
  let out = '';
  let i = 0;
  let prevSig = '';
  let prevWord = '';

  const canStartRegex = () => {
    if (!prevSig) return true;
    if ('([{,;:!&|?+-*%^~<>=\n'.includes(prevSig)) return true;
    if (JS_PREV_REGEX_KEYWORDS.has(prevWord)) return true;
    return false;
  };

  while (i < len) {
    const ch = src[i];
    const next = i + 1 < len ? src[i + 1] : '';

    if (ch === '/' && next === '/') {
      out += '  ';
      i += 2;
      while (i < len && src[i] !== '\n') {
        out += ' ';
        i++;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      out += '  ';
      i += 2;
      while (i < len && !(src[i] === '*' && src[i + 1] === '/')) {
        out += src[i] === '\n' ? '\n' : ' ';
        i++;
      }
      if (i < len) {
        out += '  ';
        i += 2;
      }
      continue;
    }

    if (ch === '\'' || ch === '"' || ch === '`') {
      const quote = ch;
      out += quote;
      i++;
      while (i < len) {
        const c = src[i];
        if (c === '\\' && i + 1 < len) {
          out += stripStrings ? (src[i + 1] === '\n' ? ' \n' : '  ') : c + src[i + 1];
          i += 2;
          continue;
        }
        if (c === quote) {
          out += quote;
          i++;
          break;
        }
        out += stripStrings ? (c === '\n' ? '\n' : ' ') : c;
        i++;
      }
      prevSig = quote;
      prevWord = '';
      continue;
    }

    if (ch === '/' && canStartRegex()) {
      out += ch;
      i++;
      let inClass = false;
      while (i < len) {
        const c = src[i];
        if (c === '\\' && i + 1 < len) {
          out += stripStrings ? '  ' : c + src[i + 1];
          i += 2;
          continue;
        }
        if (c === '[') inClass = true;
        else if (c === ']') inClass = false;
        else if (c === '/' && !inClass) {
          out += c;
          i++;
          while (i < len && /[a-z]/i.test(src[i])) {
            out += src[i];
            i++;
          }
          break;
        }
        if (c === '\n') {
          out += '\n';
          i++;
          break;
        }
        out += stripStrings ? ' ' : c;
        i++;
      }
      prevSig = '/';
      prevWord = '';
      continue;
    }

    if (/[A-Za-z_$]/.test(ch)) {
      let j = i + 1;
      while (j < len && /[A-Za-z0-9_$]/.test(src[j])) j++;
      const word = src.slice(i, j);
      out += word;
      prevWord = word;
      prevSig = word[word.length - 1];
      i = j;
      continue;
    }

    out += ch;
    if (!/\s/.test(ch)) {
      prevSig = ch;
      prevWord = '';
    } else if (ch === '\n') {
      prevSig = '\n';
      prevWord = '';
    }
    i++;
  }
  return out;
}

function offsetToLineNumber(text, offset) {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) {
    if (text[i] === '\n') line++;
  }
  return line;
}

function extractBraceBlock(text, openBraceIdx) {
  if (text[openBraceIdx] !== '{') return null;
  let depth = 0;
  for (let i = openBraceIdx; i < text.length; i++) {
    if (text[i] === '{') depth++;
    else if (text[i] === '}') {
      depth--;
      if (depth === 0) return { start: openBraceIdx, end: i, body: text.slice(openBraceIdx + 1, i) };
    }
  }
  return null;
}

function extractParenCallArgs(text, openParenIdx) {
  if (text[openParenIdx] !== '(') return null;
  let depth = 0;
  for (let i = openParenIdx; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')') {
      depth--;
      if (depth === 0) return { start: openParenIdx, end: i, body: text.slice(openParenIdx + 1, i) };
    }
  }
  return null;
}

function extractFirstCallArg(argsText) {
  let depthParen = 0;
  let depthBracket = 0;
  let depthBrace = 0;
  for (let i = 0; i < argsText.length; i++) {
    const ch = argsText[i];
    if (ch === '(') depthParen++;
    else if (ch === ')') depthParen--;
    else if (ch === '[') depthBracket++;
    else if (ch === ']') depthBracket--;
    else if (ch === '{') depthBrace++;
    else if (ch === '}') depthBrace--;
    else if (ch === ',' && depthParen === 0 && depthBracket === 0 && depthBrace === 0) {
      return { firstArg: argsText.slice(0, i), commaOffset: i };
    }
  }
  return { firstArg: argsText, commaOffset: -1 };
}

function isPreconditionIdent(expr) {
  const leaf = String(expr || '').trim().split('.').pop() || '';
  if (!leaf || leaf === 'entry') return false;
  if (QA_NEGATIVE_EVENT_HAD_HAS_RE.test(leaf)) return false;
  return SCRIPT_PRECONDITION_VAR_RE.test(leaf);
}

function hasPriorHardPreconditionAssert(prefixCode, varExpr) {
  const esc = escapeRegExp(varExpr.trim());
  const reList = [
    new RegExp(`\\bassert(?:\\.ok|\\.equal|\\.strictEqual)?\\s*\\(\\s*${esc}\\b`),
    new RegExp(`\\bexpect\\s*\\(\\s*${esc}\\s*\\)\\.(?:toBeTruthy|toBe\\s*\\(\\s*true\\s*\\)|toBeDefined)`),
    new RegExp(`\\bif\\s*\\(\\s*!\\s*${esc}\\s*\\)\\s*(?:\\{[^}]{0,220}(?:throw|process\\.exit|fail|errors\\.push|failures\\.push|ok\\s*:\\s*false)|(?:throw|process\\.exit|fail))`),
  ];
  return reList.some((re) => re.test(prefixCode));
}

function discoverVerifyScriptsForProject(projectDir) {
  const root = resolve(projectDir);
  const found = [];
  const seen = new Set();
  const addFile = (abs) => {
    if (!existsSync(abs)) return;
    let lst;
    try {
      lst = lstatSync(abs);
    } catch {
      return;
    }
    if (lst.isSymbolicLink() || !lst.isFile()) return;
    const key = normalizePathKey(abs);
    if (!seen.has(key)) {
      seen.add(key);
      found.push(abs);
    }
  };

  const walkScripts = (dir, depth, maxDepth, filterFn) => {
    if (depth > maxDepth || !existsSync(dir)) return;
    let entries = [];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      const name = ent.name;
      if (name === 'node_modules' || name === '.audit' || name === '.git') continue;
      const full = join(dir, name);
      let lst;
      try {
        lst = lstatSync(full);
      } catch {
        continue;
      }
      if (lst.isSymbolicLink()) continue;
      if (lst.isDirectory()) {
        walkScripts(full, depth + 1, maxDepth, filterFn);
      } else if (lst.isFile() && filterFn(name)) {
        addFile(full);
      }
    }
  };

  const skillsBase = join(root, '.agents', 'skills');
  if (existsSync(skillsBase)) {
    let dirs = [];
    try {
      dirs = readdirSync(skillsBase, { withFileTypes: true });
    } catch {}
    for (const d of dirs) {
      if (!d.isDirectory() || !d.name.startsWith('verify-')) continue;
      const sDir = join(skillsBase, d.name);
      walkScripts(sDir, 0, 3, (n) => /\.(?:mjs|js|cjs|ts)$/i.test(n));
      const mdPath = join(sDir, 'SKILL.md');
      if (existsSync(mdPath)) {
        const mdText = readFileSync(mdPath, 'utf8');
        const btRe = /`([^`]+)`/g;
        let m;
        while ((m = btRe.exec(mdText)) !== null) {
          const refMatches = m[1].matchAll(/(?:^|[\s"'=])((?:\.\.?\/)?[A-Za-z0-9_./-]+\.(?:mjs|js|cjs|ts))\b/g);
          for (const rm of refMatches) {
            const relCandidate = rm[1].replace(/^\.\//, '');
            const fromRoot = resolve(root, relCandidate);
            if (existsSync(fromRoot)) addFile(fromRoot);
            else {
              const fromSkill = resolve(sDir, relCandidate);
              if (existsSync(fromSkill)) addFile(fromSkill);
            }
          }
        }
      }
    }
  }

  for (const sub of ['scripts', 'tests']) {
    walkScripts(join(root, sub), 0, 3, (n) => SCRIPT_VERIFY_FILE_RE.test(n));
  }

  found.sort();
  return found;
}

const SCRIPT_GUI_SIGNAL_RE =
  /\b(?:playwright|puppeteer|cypress|selenium|webdriverio|tauri-driver|winappdriver|pywinauto|uiautomation|cua-driver|BrowserWindow|WebView2|Page\.captureScreenshot|Runtime\.evaluate|page\.goto|page\.locator|page\.screenshot|windowTitle|filledRatio|leftBlankRatio|screencap|flutter\s+drive|connected[A-Za-z0-9_]*AndroidTest)\b|localhost:9222|127\.0\.0\.1:9222/i;
const SCRIPT_GUI_DRIVER_ACTION_RE =
  /\b(?:playwright|puppeteer|cypress|tauri-driver|winappdriver|pywinauto|uiautomation|cua-driver|BrowserWindow|Page\.captureScreenshot|page\.goto|page\.click|page\.locator|browser\.newPage|chromium\.launch|adb\b|flutter\s+drive)\b|localhost:9222|127\.0\.0\.1:9222/i;
const SCRIPT_SCREENSHOT_CALL_RE =
  /\b(?:captureScreenshot|takeScreenshot|saveScreenshot|captureWindow|grabScreen|copyFromScreen|screenshot|screencap)\s*\(/gi;
const SCRIPT_SCREENSHOT_STR_CALL_RE =
  /['"`]Page\.captureScreenshot['"`]|\badb\b[^\n;]{0,120}\bscreencap\b|['"`]screencap['"`]/gi;
const SCRIPT_CONTENT_INTEGRITY_CHECK_RE =
  /\b(?:contentIntegrity|textAudit|textIntegrity|uiTextAudit|renderedTextSamples|visibleTexts|uiTextSamples|uiTextChecks|capturedTexts|ocrTexts|renderedText|visibleText|uiText|textSample|getVisibleTexts|ocrText|garbled|mojibake|detectTextCorruption|corruptedText|ufffd|assertText|checkText|verifyText|checkUiText|auditText|allInnerTexts|allTextContents|ariaSnapshot|dumpWindowHierarchy)\b|\\uFFFD|\uFFFD|锟斤拷/i;
const SCRIPT_SCREENSHOT_HELPER_NAME_RE = /(?:shot|screen|snap|capture)/i;
const SCRIPT_SCREENSHOT_HELPER_DISQUALIFY_RE = /\b(?:page\.goto|browser\.newPage|chromium\.launch)\b/i;
const SCRIPT_FAILURE_COND_RE =
  /!\s*(?:ok|passed|pass|success|valid|healthy|allOk)\b|(?:ok|passed|pass|success|valid|healthy|allOk)\s*===?\s*false\b|===?\s*false\b|\b(?:err|error|failed|fail|failure|hasError|hasFailure|issues\.length|errors\.length)\b/;
const SCRIPT_CONTROL_KEYWORDS = new Set([
  'if',
  'for',
  'while',
  'switch',
  'catch',
  'with',
  'else',
  'try',
  'finally',
  'do',
  'return',
  'function',
  'class',
  'constructor',
  'get',
  'set',
]);

function collectScreenshotHelperDefs(codeNoStr, codeKeepStr) {
  const helpers = [];
  const seenOpenBraces = new Set();
  const candidates = [];
  const patterns = [
    /(?:^|[;\n{,])\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)\s*\{/gm,
    /(?:^|[;\n{,])\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>\s*\{/gm,
    /(?:^|[;\n{,])\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?function(?:\s+[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\)\s*\{/gm,
    /(?:^|[;\n{,])\s*(?:static\s+)?(?:async\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)\n]*\)\s*\{/gm,
  ];
  for (const re of patterns) {
    let m;
    while ((m = re.exec(codeNoStr)) !== null) {
      const name = m[1];
      if (!name || SCRIPT_CONTROL_KEYWORDS.has(name)) continue;
      const openBraceIdx = m.index + m[0].length - 1;
      if (seenOpenBraces.has(openBraceIdx)) continue;
      seenOpenBraces.add(openBraceIdx);
      candidates.push({ name, declStart: m.index, openBraceIdx });
    }
  }
  for (const cand of candidates) {
    const block = extractBraceBlock(codeNoStr, cand.openBraceIdx);
    if (!block) continue;
    const bodyNoStr = codeNoStr.slice(block.start, block.end + 1);
    const bodyKeepStr = codeKeepStr.slice(block.start, block.end + 1);
    const hasRawShot =
      new RegExp(SCRIPT_SCREENSHOT_CALL_RE.source, 'i').test(bodyNoStr) ||
      new RegExp(SCRIPT_SCREENSHOT_STR_CALL_RE.source, 'i').test(bodyKeepStr);
    if (!hasRawShot) continue;
    const hasLoop = /\b(?:for|while)\s*\(/.test(bodyNoStr);
    const nonEmptyLines = bodyNoStr.split('\n').filter((l) => l.trim().length > 0).length;
    const isNamedHelper =
      SCRIPT_SCREENSHOT_HELPER_NAME_RE.test(cand.name) &&
      bodyNoStr.length <= 1200 &&
      (!hasLoop || bodyNoStr.length <= 600);
    const isShortWrapper =
      bodyNoStr.length <= 600 &&
      !hasLoop &&
      nonEmptyLines <= 15 &&
      !SCRIPT_SCREENSHOT_HELPER_DISQUALIFY_RE.test(bodyKeepStr);
    if (!isNamedHelper && !isShortWrapper) continue;
    helpers.push({ name: cand.name, declStart: cand.declStart, bodyStart: block.start, bodyEnd: block.end });
  }
  return helpers;
}

function matchInlineFailureIf(linePrefix) {
  const ifRe = /\bif\s*\(/g;
  let m;
  let lastMatch = null;
  while ((m = ifRe.exec(linePrefix)) !== null) {
    lastMatch = m;
  }
  if (!lastMatch) return false;
  const openIdx = lastMatch.index + lastMatch[0].length - 1;
  const paren = extractParenCallArgs(linePrefix, openIdx);
  if (!paren) return false;
  const after = linePrefix.slice(paren.end + 1);
  if (/^\s*\{/.test(after) || after.includes(';')) return false;
  return SCRIPT_FAILURE_COND_RE.test(paren.body);
}

function detectScriptGuiSignals(codeKeepStr) {
  const hits = new Set();
  const re = new RegExp(SCRIPT_GUI_SIGNAL_RE.source, 'gi');
  let m;
  while ((m = re.exec(codeKeepStr)) !== null) {
    hits.add(m[0].toLowerCase());
  }
  return [...hits];
}

function isOffsetInsideFailureOnlyBranch(codeNoStr, offset) {
  const prefix = codeNoStr.slice(Math.max(0, offset - 800), offset);
  const lineStart = prefix.lastIndexOf('\n');
  const currentLinePrefix = prefix.slice(lineStart + 1);
  if (/\?\s*null\s*:\s*[^;\n]*$/.test(currentLinePrefix)) return true;

  const stmtOnLine = currentLinePrefix.slice(currentLinePrefix.lastIndexOf(';') + 1);
  if (matchInlineFailureIf(stmtOnLine)) return true;

  if (lineStart > 0 && !currentLinePrefix.includes(';') && !/\bif\s*\(/.test(stmtOnLine)) {
    const beforeLines = prefix.slice(0, lineStart).split('\n');
    for (let li = beforeLines.length - 1; li >= 0; li--) {
      const prevLine = beforeLines[li].trim();
      if (!prevLine) continue;
      if (prevLine.endsWith(')') && matchInlineFailureIf(prevLine)) return true;
      break;
    }
  }

  let depth = 0;
  for (let i = prefix.length - 1; i >= 0; i--) {
    const ch = prefix[i];
    if (ch === '}') depth++;
    else if (ch === '{') {
      if (depth > 0) {
        depth--;
      } else {
        const header = prefix.slice(Math.max(0, i - 160), i).trim();
        if (/\bcatch\s*(?:\([^)]*\))?\s*$/.test(header)) return true;
        if (header.endsWith(')') && matchInlineFailureIf(header)) return true;
        if (/\btry\s*$/.test(header)) continue;
        return false;
      }
    }
  }
  return false;
}

export function scanVerifyScriptsForFakeGreen({
  projectDir = '',
  scriptPaths = [],
  inlineSources = [],
  maxEarlyBreakIter = 5,
} = {}) {
  const targets = [];
  const seenPathKeys = new Set();
  const pushFileTarget = (p) => {
    const trimmed = String(p || '').trim();
    if (!trimmed) return;
    let abs = isAbsolute(trimmed) ? resolve(trimmed) : projectDir ? resolve(projectDir, trimmed) : resolve(trimmed);
    if (!existsSync(abs) && projectDir && !isAbsolute(trimmed)) abs = resolve(trimmed);
    const key = normalizePathKey(abs);
    if (seenPathKeys.has(key) || !existsSync(abs)) return;
    seenPathKeys.add(key);
    targets.push({ source: projectDir ? relative(resolve(projectDir), abs).replace(/\\/g, '/') : abs, code: readFileSync(abs, 'utf8') });
  };

  if (projectDir) {
    for (const p of discoverVerifyScriptsForProject(projectDir)) pushFileTarget(p);
  }
  for (const p of Array.isArray(scriptPaths) ? scriptPaths : []) pushFileTarget(p);
  for (let i = 0; i < (Array.isArray(inlineSources) ? inlineSources.length : 0); i++) {
    const it = inlineSources[i];
    if (typeof it === 'string') targets.push({ source: `inline-script-${i}`, code: it });
    else if (isPlainObject(it) && typeof it.code === 'string') {
      targets.push({ source: it.source || `inline-script-${i}`, code: it.code });
    }
  }

  const violations = [];
  const scannedScripts = [];

  for (const target of targets) {
    scannedScripts.push(target.source);
    const codeNoStr = stripJsCommentsPreserveLines(target.code, true);
    const codeKeepStr = stripJsCommentsPreserveLines(target.code, false);
    const linesNoStr = codeNoStr.split('\n');

    const conjRe = /\bif\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*&&\s*!\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)/g;
    let cm;
    while ((cm = conjRe.exec(codeNoStr)) !== null) {
      const lhs = cm[1];
      if (!isPreconditionIdent(lhs)) continue;
      const prefix = codeNoStr.slice(0, cm.index);
      if (hasPriorHardPreconditionAssert(prefix, lhs)) continue;
      const lineNo = offsetToLineNumber(codeNoStr, cm.index);
      violations.push({
        code: 'CONDITIONAL_SKIP_FAKE_GREEN',
        subcode: 'CONJUNCTIVE_PRECONDITION_GUARD',
        source: target.source,
        location: `line:${lineNo}`,
        message: `检测到合取前置漏判 if (${lhs} && !${cm[2]})，前置缺失时将静默跳过失败分支`,
        fixHint: `先对 ${lhs} 执行硬断言（如 assert.ok(${lhs}) 或 if (!${lhs}) throw），再校验后续状态`,
        evidence: { preconditionVar: lhs, checkedVar: cm[2], line: lineNo },
      });
    }

    const ifGuardRe = /\bif\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)\s*\{/g;
    let im;
    while ((im = ifGuardRe.exec(codeNoStr)) !== null) {
      const condVar = im[1];
      if (!isPreconditionIdent(condVar)) continue;
      const openIdx = im.index + im[0].length - 1;
      const block = extractBraceBlock(codeNoStr, openIdx);
      if (!block) continue;
      const after = codeNoStr.slice(block.end + 1).trimStart();
      if (/^else\b/.test(after)) continue;
      if (!/\b(?:assert(?:\.\w+)?|expect|fail|errors\.push|failures\.push|violations\.push|passed\s*=|ok\s*=|status\s*=|verify|check)\b/.test(block.body)) {
        continue;
      }
      const prefix = codeNoStr.slice(0, im.index);
      if (hasPriorHardPreconditionAssert(prefix, condVar)) continue;
      const lineNo = offsetToLineNumber(codeNoStr, im.index);
      violations.push({
        code: 'CONDITIONAL_SKIP_FAKE_GREEN',
        subcode: 'UNGUARDED_IF_WITHOUT_ELSE_ASSERT',
        source: target.source,
        location: `line:${lineNo}`,
        message: `检测到无 else 前置保护块 if (${condVar}) { ... } 包裹断言，前置缺失时会静默绿灯`,
        fixHint: `为 ${condVar} 补齐前置硬断言或 else 失败分支，禁止跳过断言直接通过`,
        evidence: { preconditionVar: condVar, line: lineNo },
      });
    }

    const breakRe = /\bif\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(>=|>|===|==)\s*(\d+)\s*\)\s*(?:(\{)|(break\b))/g;
    let bm;
    while ((bm = breakRe.exec(codeNoStr)) !== null) {
      const op = bm[2];
      const rawN = Number.parseInt(bm[3], 10);
      const effIter = op === '>' ? rawN + 1 : rawN;
      if (effIter > maxEarlyBreakIter) continue;
      if (bm[4] === '{') {
        const openIdx = bm.index + bm[0].length - 1;
        const block = extractBraceBlock(codeNoStr, openIdx);
        if (!block || !/\bbreak\b/.test(block.body)) continue;
      }
      const lineNo = offsetToLineNumber(codeNoStr, bm.index);
      const ctxSlice = linesNoStr.slice(Math.max(0, lineNo - 26), Math.min(linesNoStr.length, lineNo + 25)).join('\n');
      if (!/\b(?:for|while)\s*\(/.test(ctxSlice) || !SCRIPT_ASYNC_SAMPLING_CTX_RE.test(ctxSlice)) continue;
      violations.push({
        code: 'EARLY_BREAK_SAMPLING',
        subcode: 'TINY_ITERATION_HARD_BREAK',
        source: target.source,
        location: `line:${lineNo}`,
        message: `在异步采样/观测循环内检测到极小迭代早退 if (${bm[1]} ${op} ${rawN}) break`,
        fixHint: '删除硬编码早退 break，按完整观测截止时间窗口持续采样后再判定',
        evidence: { iterVar: bm[1], operator: op, threshold: rawN, maxEarlyBreakIter, line: lineNo },
      });
    }

    const shortForRe = /\bfor\s*\(\s*(?:let|var)\s+([A-Za-z_$]\w*)\s*=\s*0\s*;\s*\1\s*(<|<=)\s*(\d+)\s*;\s*(?:\1\+\+|\+\+\1|\1\s*\+=\s*1)\s*\)\s*\{/g;
    let fm;
    while ((fm = shortForRe.exec(codeNoStr)) !== null) {
      const rawN = Number.parseInt(fm[3], 10);
      const iters = fm[2] === '<=' ? rawN + 1 : rawN;
      if (iters < 1 || iters > maxEarlyBreakIter) continue;
      const openIdx = fm.index + fm[0].length - 1;
      const block = extractBraceBlock(codeNoStr, openIdx);
      if (!block) continue;
      const sleepMatch =
        /\b(?:sleep|wait|delay|waitForTimeout)\s*\(\s*(\d+)\s*\)/.exec(block.body) ||
        /\bsetTimeout\s*\([^,]+,\s*(\d+)\s*\)/.exec(block.body);
      if (!sleepMatch) continue;
      const sleepMs = Number.parseInt(sleepMatch[1], 10);
      if (!(sleepMs > 0 && sleepMs <= 250)) continue;
      const lineNo = offsetToLineNumber(codeNoStr, fm.index);
      const ctxSlice = linesNoStr.slice(Math.max(0, lineNo - 12), Math.min(linesNoStr.length, lineNo + 20)).join('\n');
      if (/\b(?:Date\.now|performance\.now|deadline)\b/.test(ctxSlice)) continue;
      if (!SCRIPT_ASYNC_SAMPLING_CTX_RE.test(ctxSlice) && iters * sleepMs > 250) continue;
      violations.push({
        code: 'EARLY_BREAK_SAMPLING',
        subcode: 'SHORT_FIXED_POLL_LOOP',
        source: target.source,
        location: `line:${lineNo}`,
        message: `检测到极短固定次轮询循环 (${iters} 次 x ${sleepMs}ms = ${iters * sleepMs}ms) 且无截止时间窗口`,
        fixHint: '使用基于 Date.now() 截止时间且覆盖完整 UI 延迟阈值的持续观测窗口',
        evidence: { iterations: iters, sleepMs, totalWindowMs: iters * sleepMs, line: lineNo },
      });
    }

    const negNetMatches = [];
    const negPatterns = [
      /\bassert\.(?:equal|strictEqual)\s*\(\s*([^,\n)]+?)\s*,\s*0\s*[,)]/g,
      /\bassert(?:\.ok)?\s*\(\s*([^,\n)]+?)\s*(?:<=|<|===|==)\s*\d+\s*[,)]/g,
      /\bexpect\s*\(\s*([^)\n]+?)\s*\)\.(?:toBe|toEqual)\s*\(\s*0\s*\)/g,
      /\bexpect\s*\(\s*([^)\n]+?)\s*\)\.(?:toBeLessThanOrEqual|toBeLessThan)\s*\(\s*\d+\s*\)/g,
      /\bif\s*\(\s*([A-Za-z0-9_$.]+)\s*(?:>|>=|!==|!=)\s*\d+\s*\)\s*(?:\{[^}]{0,220}(?:throw|fail|push|process\.exit)|(?:throw|fail|process\.exit))/g,
    ];
    for (const re of negPatterns) {
      let nm;
      while ((nm = re.exec(codeNoStr)) !== null) {
        const expr = nm[1].trim();
        if (SCRIPT_NET_NEG_VAR_RE.test(expr)) {
          negNetMatches.push({ expr, line: offsetToLineNumber(codeNoStr, nm.index) });
        }
      }
    }
    if (negNetMatches.length > 0) {
      const hasPositiveAssert =
        new RegExp(`\\bassert(?:\\.ok)?\\s*\\([^;\\n]*${SCRIPT_NET_POS_VAR_RE.source}[^;\\n]*(?:>\\s*0|>=\\s*1|!==\\s*0|!=\\s*0)`).test(codeNoStr) ||
        new RegExp(`\\bassert(?:\\.ok)?\\s*\\([^;\\n]*(?:0\\s*<|1\\s*<=)[^;\\n]*${SCRIPT_NET_POS_VAR_RE.source}`).test(codeNoStr) ||
        new RegExp(`\\bexpect\\s*\\([^)\\n]*${SCRIPT_NET_POS_VAR_RE.source}[^)\\n]*\\)\\.(?:toBeGreaterThan\\s*\\(\\s*0\\s*\\)|toBeGreaterThanOrEqual\\s*\\(\\s*1\\s*\\)|not\\.toBe\\s*\\(\\s*0\\s*\\))`).test(codeNoStr) ||
        new RegExp(`\\bif\\s*\\([^)\\n]*${SCRIPT_NET_POS_VAR_RE.source}[^)\\n]*(?:<=\\s*0|===\\s*0|==\\s*0|<\\s*1)\\s*\\)[^;\\n]*(?:\\{[^}]{0,220}(?:throw|fail|push|process\\.exit|ok\\s*:\\s*false)|(?:throw|fail|process\\.exit))`).test(codeNoStr);
      if (!hasPositiveAssert) {
        const first = negNetMatches[0];
        violations.push({
          code: 'BLIND_NEGATIVE_NETWORK_ASSERTION',
          subcode: 'MISSING_POSITIVE_OBSERVED_ASSERT',
          source: target.source,
          location: `line:${first.line}`,
          message: `存在负向网络/轮询断言 (${first.expr})，但同脚本未断言正向总观测数 > 0`,
          fixHint: '在同一脚本中补充 assert.ok(totalObserved > 0) / assert.ok(totalBackendReqs > 0) 正向探针校验',
          evidence: { negativeAssertions: negNetMatches.slice(0, 5), line: first.line },
        });
      }
    }

    const exemptionAssignRe =
      /\b(allowColdMask|allowMask|allowFailure|skipMaskCheck|ignoreFailure|bypassGate|gateBypass|maskExempted|failureExempted|coldMaskExempted|exempt[A-Z][A-Za-z0-9_]*)\s*(?:=|:)\s*true\b/g;
    let exm;
    const seenExemptionLines = new Set();
    while ((exm = exemptionAssignRe.exec(codeNoStr)) !== null) {
      const lineNo = offsetToLineNumber(codeNoStr, exm.index);
      seenExemptionLines.add(lineNo);
      violations.push({
        code: 'FAKE_GREEN_EXEMPTION_BACKDOOR',
        subcode: 'EXEMPTION_DEFAULT_TRUE',
        source: target.source,
        location: `line:${lineNo}`,
        message: `检测到放水豁免开关默认启用 (${exm[1]} = true)`,
        fixHint: '删除豁免开关或禁止以默认放行绕过失败断言',
        evidence: { flagName: exm[1], line: lineNo },
      });
    }

    const exemptionGuardRe =
      /\b(?:if\s*\([^)\n]{0,120}\b(allowColdMask|allowMask|allowFailure|skipMaskCheck|ignoreFailure|bypassGate|gateBypass|maskExempted|failureExempted|coldMaskExempted|exempt[A-Z][A-Za-z0-9_]*)\b[^)\n]{0,120}\)|!\s*(allowColdMask|allowMask|allowFailure|skipMaskCheck|ignoreFailure|bypassGate|gateBypass|maskExempted|failureExempted|coldMaskExempted|exempt[A-Z][A-Za-z0-9_]*)\s*&&)/g;
    let exg;
    while ((exg = exemptionGuardRe.exec(codeNoStr)) !== null) {
      const flagName = exg[1] || exg[2];
      const lineNo = offsetToLineNumber(codeNoStr, exg.index);
      if (seenExemptionLines.has(lineNo)) continue;
      const ctxSlice = linesNoStr.slice(Math.max(0, lineNo - 2), Math.min(linesNoStr.length, lineNo + 8)).join('\n');
      if (!/\b(?:assert|expect|throw|fail|error|errors|failures|violations|skip|continue|return|pass|ok|mask)\b/i.test(ctxSlice)) {
        continue;
      }
      seenExemptionLines.add(lineNo);
      violations.push({
        code: 'FAKE_GREEN_EXEMPTION_BACKDOOR',
        subcode: 'EXEMPTION_BRANCH_BYPASS',
        source: target.source,
        location: `line:${lineNo}`,
        message: `检测到条件分支通过豁免开关 (${flagName}) 绕过失败或断言`,
        fixHint: '移除豁免分支，让异常场景按真实红灯暴露',
        evidence: { flagName, line: lineNo },
      });
    }

    const tautologyConstRe =
      /\b(?:assert(?:\.ok)?\s*\(\s*true\s*(?:,|\))|expect\s*\(\s*(true|false)\s*\)\.(?:toBe|toEqual)\s*\(\s*\1\s*\))/g;
    let tm;
    while ((tm = tautologyConstRe.exec(codeNoStr)) !== null) {
      const lineNo = offsetToLineNumber(codeNoStr, tm.index);
      violations.push({
        code: 'TAUTOLOGICAL_OR_DEAD_ASSERTION',
        subcode: 'CONSTANT_TRUTH_ASSERTION',
        source: target.source,
        location: `line:${lineNo}`,
        message: '检测到恒真常量断言 (assert(true) / expect(true).toBe(true))',
        fixHint: '替换为针对真实状态或运行结果的业务断言',
        evidence: { snippet: tm[0].slice(0, 60), line: lineNo },
      });
    }

    const deadBranchRe = /\bif\s*\(\s*(?:false|0)\s*\)\s*\{/g;
    let dm;
    while ((dm = deadBranchRe.exec(codeNoStr)) !== null) {
      const openIdx = dm.index + dm[0].length - 1;
      const block = extractBraceBlock(codeNoStr, openIdx);
      if (!block) continue;
      if (/\b(?:assert(?:\.\w+)?|expect|throw|fail|process\.exit)\b/.test(block.body)) {
        const lineNo = offsetToLineNumber(codeNoStr, dm.index);
        violations.push({
          code: 'TAUTOLOGICAL_OR_DEAD_ASSERTION',
          subcode: 'DEAD_BRANCH_ASSERTION',
          source: target.source,
          location: `line:${lineNo}`,
          message: '检测到死分支 if (false/0) 包裹断言或失败逻辑',
          fixHint: '移除禁用分支，恢复真实断言执行',
          evidence: { line: lineNo },
        });
      }
    }

    const selfCompareRe =
      /\b(?:assert(?:\.ok)?\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*(?:===|==|<=|>=)\s*\1(?![A-Za-z0-9_$.])|assert\.(?:equal|strictEqual|deepEqual|deepStrictEqual)\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*,\s*\2\s*[,)]|expect\s*\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)\.(?:toBe|toEqual|toStrictEqual|toBeLessThanOrEqual|toBeGreaterThanOrEqual)\s*\(\s*\3\s*\))/g;
    let sm;
    while ((sm = selfCompareRe.exec(codeNoStr)) !== null) {
      const ident = sm[1] || sm[2] || sm[3];
      const lineNo = offsetToLineNumber(codeNoStr, sm.index);
      violations.push({
        code: 'TAUTOLOGICAL_OR_DEAD_ASSERTION',
        subcode: 'SELF_COMPARISON_ASSERTION',
        source: target.source,
        location: `line:${lineNo}`,
        message: `检测到断言内同标识符自比较 (${ident})，恒真无检测力`,
        fixHint: '将实际观测值与独立期望基线对比，严禁同变量自比',
        evidence: { ident, line: lineNo },
      });
    }

    const rangeTautologyRe =
      /\b(vr|visibleRange|range)\.to\s*-\s*\1\.from\s*<=\s*(?:[A-Za-z_$][A-Za-z0-9_$.]*\.)?(?:barCount|bars\.length|totalBars|loadedBars)\b/g;
    let rm;
    while ((rm = rangeTautologyRe.exec(codeNoStr)) !== null) {
      const lineNo = offsetToLineNumber(codeNoStr, rm.index);
      violations.push({
        code: 'TAUTOLOGICAL_OR_DEAD_ASSERTION',
        subcode: 'VIEWPORT_RANGE_TAUTOLOGY',
        source: target.source,
        location: `line:${lineNo}`,
        message: `检测到视口区间恒真比较 (${rm[0]})，无法发现视口欠充或左留白`,
        fixHint: '改为校验 filledRatio >= minFilledRatio 且 leftBlankRatio <= maxLeftBlankRatio',
        evidence: { snippet: rm[0], line: lineNo },
      });
    }

    const hasViewportSemantic =
      /\b(?:viewport|visibleRange|chart|candle|kline|canvas|render(?:ed|ing)?|pagination|paginate|infiniteScroll|scrollContainer|barCount|loadedBars)\b/i.test(
        codeNoStr,
      );
    const hasCoverageGuard =
      /\b(?:filledRatio|leftBlankRatio|effectiveCapacity|visibleCapacity|minFillRatio|minFilledRatio|maxLeftBlankRatio|coverageRatio|fillRatio|viewportFill|blankRatio|underfilled)\b/i.test(
        codeNoStr,
      );
    if (hasViewportSemantic && !hasCoverageGuard) {
      const shallowRe =
        /\b(?:assert(?:\.ok)?\s*\([^;\n]*\b(?:barCount|bars\.length|loadedBars|totalBars|renderedBars|visibleBars|items\.length|rows\.length)\s*(?:>\s*0|>=\s*(?:[1-9]|[12]\d|30)\b)|expect\s*\([^)\n]*\b(?:barCount|bars\.length|loadedBars|totalBars|renderedBars|visibleBars|items\.length|rows\.length)\b[^)\n]*\)\.(?:toBeGreaterThan\s*\(\s*0\s*\)|toBeGreaterThanOrEqual\s*\(\s*(?:[1-9]|[12]\d|30)\s*\)))/g;
      const shM = shallowRe.exec(codeNoStr);
      if (shM) {
        const lineNo = offsetToLineNumber(codeNoStr, shM.index);
        violations.push({
          code: 'SHALLOW_PRESENCE_ONLY_CHECK',
          subcode: 'WEAK_LOWER_BOUND_WITHOUT_FILL_RATIO',
          source: target.source,
          location: `line:${lineNo}`,
          message: '视口/渲染类验收脚本仅用弱下界 (>0 / >=1..30) 充数，缺少视口铺满率或左留白比例硬校验',
          fixHint: '补充 filledRatio / leftBlankRatio / effectiveCapacity 视口铺满硬断言，禁止仅测有数据即放行',
          evidence: { snippet: shM[0].slice(0, 80), line: lineNo },
        });
      }
    }

    const scriptGuiSignals = detectScriptGuiSignals(codeKeepStr);
    if (scriptGuiSignals.length > 0) {
      const headlessLaunchPatterns = [
        { re: /\bheadless\s*:\s*(?:true|['"]new['"])/g, subcode: 'HEADLESS_OPTION_ENABLED' },
        { re: /--headless\b|-WindowStyle\s+Hidden\b/gi, subcode: 'HEADLESS_CLI_FLAG' },
      ];
      for (const pat of headlessLaunchPatterns) {
        let hm;
        while ((hm = pat.re.exec(codeKeepStr)) !== null) {
          const lineNo = offsetToLineNumber(codeKeepStr, hm.index);
          violations.push({
            code: 'GUI_BLIND_HEADLESS_OR_HIDDEN_LAUNCH',
            subcode: pat.subcode,
            source: target.source,
            location: `line:${lineNo}`,
            message: `GUI 验收脚本禁止启用无头/隐藏窗口启动 (${hm[0].slice(0, 60)})`,
            fixHint: '使用可见窗口启动被测 GUI 应用（headless: false / show: true），严禁后台盲跑',
            evidence: { snippet: hm[0].slice(0, 80), line: lineNo },
          });
        }
      }

      const bwRe = /\bnew\s+BrowserWindow\s*\(\s*\{/g;
      let bwm;
      while ((bwm = bwRe.exec(codeNoStr)) !== null) {
        const openBraceIdx = bwm.index + bwm[0].length - 1;
        const block = extractBraceBlock(codeNoStr, openBraceIdx);
        if (block && /\bshow\s*:\s*false\b/.test(block.body)) {
          const lineNo = offsetToLineNumber(codeNoStr, bwm.index);
          violations.push({
            code: 'GUI_BLIND_HEADLESS_OR_HIDDEN_LAUNCH',
            subcode: 'BROWSER_WINDOW_SHOW_FALSE',
            source: target.source,
            location: `line:${lineNo}`,
            message: 'GUI 验收脚本禁止启用无头/隐藏窗口启动 (new BrowserWindow({ show: false }))',
            fixHint: '使用可见窗口启动被测 GUI 应用（headless: false / show: true），严禁后台盲跑',
            evidence: { snippet: codeKeepStr.slice(bwm.index, Math.min(block.end + 1, bwm.index + 80)), line: lineNo },
          });
        }
      }

      const spawnCallRe = /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(/g;
      let spm;
      while ((spm = spawnCallRe.exec(codeNoStr)) !== null) {
        const openParenIdx = spm.index + spm[0].length - 1;
        const callBlock = extractParenCallArgs(codeNoStr, openParenIdx);
        if (!callBlock || !/\bwindowsHide\s*:\s*true\b/.test(callBlock.body)) continue;
        const keepArgs = codeKeepStr.slice(callBlock.start + 1, callBlock.end);
        const { commaOffset } = extractFirstCallArg(callBlock.body);
        const exeExpr = (commaOffset >= 0 ? keepArgs.slice(0, commaOffset) : keepArgs).trim();
        const isGuiExeExpr =
          /\b(?:appExe|desktopExe|guiExe|binaryPath|exePath|appBinary|appPath|clientExe)\b/i.test(exeExpr) ||
          (/\.exe['"`]\s*$/i.test(exeExpr) && !/\b(?:node|cmd|powershell|pwsh|git|cargo|python|python3|npm|npx|adb)\.exe/i.test(exeExpr));
        if (isGuiExeExpr) {
          const lineNo = offsetToLineNumber(codeNoStr, spm.index);
          violations.push({
            code: 'GUI_BLIND_HEADLESS_OR_HIDDEN_LAUNCH',
            subcode: 'GUI_SPAWN_WINDOWS_HIDE_TRUE',
            source: target.source,
            location: `line:${lineNo}`,
            message: `GUI 应用进程启动传入了 windowsHide: true (${exeExpr.slice(0, 60)})`,
            fixHint: '启动被测 GUI 可执行文件时将 windowsHide 设为 false 或移除，确保窗口真实可见渲染',
            evidence: { exeExpr: exeExpr.slice(0, 80), line: lineNo },
          });
        }
      }

      const effectiveCodeLines = linesNoStr.filter((l) => l.trim().length > 0).length;
      const isGuiDriverScript = SCRIPT_GUI_DRIVER_ACTION_RE.test(codeKeepStr);
      const shotHelpers = collectScreenshotHelperDefs(codeNoStr, codeKeepStr);
      const isInsideHelperDef = (offset) => shotHelpers.some((h) => offset >= h.declStart && offset <= h.bodyEnd);
      const shotCalls = [];
      const seenShotOffsets = new Set();
      const recordShotCall = (offset, snippet) => {
        if (seenShotOffsets.has(offset)) return;
        seenShotOffsets.add(offset);
        shotCalls.push({
          offset,
          line: offsetToLineNumber(codeNoStr, offset),
          snippet,
          failOnly: isOffsetInsideFailureOnlyBranch(codeNoStr, offset),
        });
      };
      const shotRe = new RegExp(SCRIPT_SCREENSHOT_CALL_RE.source, 'gi');
      let scm;
      while ((scm = shotRe.exec(codeNoStr)) !== null) {
        if (isInsideHelperDef(scm.index)) continue;
        recordShotCall(scm.index, scm[0]);
      }
      const shotStrRe = new RegExp(SCRIPT_SCREENSHOT_STR_CALL_RE.source, 'gi');
      let ssm;
      while ((ssm = shotStrRe.exec(codeKeepStr)) !== null) {
        if (isInsideHelperDef(ssm.index)) continue;
        recordShotCall(ssm.index, ssm[0]);
      }
      const uniqueHelperNames = [...new Set(shotHelpers.map((h) => h.name))];
      for (const helperName of uniqueHelperNames) {
        const escaped = helperName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const helperCallRe = new RegExp(`(?:\\.|^|[^\\w$])(${escaped})\\s*\\(`, 'gm');
        let hcm;
        while ((hcm = helperCallRe.exec(codeNoStr)) !== null) {
          const nameOffset = hcm.index + hcm[0].indexOf(hcm[1]);
          if (isInsideHelperDef(nameOffset)) continue;
          const beforeName = codeNoStr.slice(Math.max(0, nameOffset - 24), nameOffset);
          if (/\bfunction\s+$/.test(beforeName)) continue;
          const openParenIdx = hcm.index + hcm[0].length - 1;
          const paren = extractParenCallArgs(codeNoStr, openParenIdx);
          if (paren) {
            const afterClose = codeNoStr.slice(paren.end + 1, paren.end + 16).trimStart();
            if (afterClose.startsWith('{')) continue;
          }
          recordShotCall(nameOffset, `${helperName}(`);
        }
      }
      if (shotCalls.length > 0 && shotCalls.every((c) => c.failOnly)) {
        violations.push({
          code: 'FAIL_ONLY_SCREENSHOT_BLIND_PASS',
          subcode: 'SCREENSHOT_ONLY_ON_FAILURE_BRANCH',
          source: target.source,
          location: `line:${shotCalls[0].line}`,
          message: 'GUI 验收脚本仅在失败/异常分支截屏，通过态 0 截屏，无法留下真实界面视觉证据',
          fixHint: '为关键通过态步骤无条件截屏落盘并写入 QA 报告，严禁仅失败时截屏',
          evidence: { screenshotCalls: shotCalls.map((c) => ({ line: c.line, snippet: c.snippet })) },
        });
      } else if (shotCalls.length === 0 && effectiveCodeLines >= 40 && isGuiDriverScript) {
        violations.push({
          code: 'FAIL_ONLY_SCREENSHOT_BLIND_PASS',
          subcode: 'ZERO_SCREENSHOT_CALLS_IN_GUI_SCRIPT',
          source: target.source,
          location: 'line:1',
          message: `GUI 驱动验收脚本 (${effectiveCodeLines} 行) 通篇未调用任何截屏接口`,
          fixHint: '在核心通过态步骤增加真实截屏并落盘 PNG/JPEG/WebP 证据文件',
          evidence: { effectiveCodeLines, guiSignals: scriptGuiSignals.slice(0, 6) },
        });
      }

      if (effectiveCodeLines >= 40 && isGuiDriverScript && !SCRIPT_CONTENT_INTEGRITY_CHECK_RE.test(codeKeepStr)) {
        violations.push({
          code: 'GUI_SCRIPT_MISSING_CONTENT_INTEGRITY_CHECK',
          subcode: 'NO_VISIBLE_TEXT_OR_MOJIBAKE_AUDIT',
          source: target.source,
          location: 'line:1',
          message: `GUI 驱动验收脚本 (${effectiveCodeLines} 行) 通篇缺少可见文本读取或乱码完整性校验`,
          fixHint: '读取页面/窗口真实渲染文本并校验零乱码（\\uFFFD / GBK乱码 / NaN / undefined），将结果写入 contentIntegrity',
          evidence: { effectiveCodeLines, guiSignals: scriptGuiSignals.slice(0, 6) },
        });
      }
    }
  }

  const summaryByCode = summarizeViolationsByCode(violations);
  return {
    ok: violations.length === 0,
    code: violations.length === 0 ? 'OK' : 'VERIFY_SCRIPT_FAKE_GREEN_RISK',
    scannedCount: targets.length,
    scannedScripts,
    violationCount: violations.length,
    violations,
    summaryByCode,
  };
}

function runDeliveryQaReportGate({ root, auditDir, taskId, qaReports = [], auditQaReports = true, qaAuditOptions = {} }) {
  if (!auditQaReports) return { checked: false, blocked: false, summary: null };
  const list = Array.isArray(qaReports) ? qaReports : [];
  const inlineReports = list.filter((x) => x && typeof x === 'object');
  const explicitPaths = list.filter((x) => typeof x === 'string' && x.trim()).map((s) => s.trim());
  const reportPaths = explicitPaths.length > 0 || inlineReports.length > 0 ? explicitPaths : discoverProjectQaReports(root, auditDir);
  if (inlineReports.length === 0 && reportPaths.length === 0) {
    return { checked: false, blocked: false, summary: null };
  }
  const qaAudit = auditQaReport({
    reports: inlineReports,
    reportPaths,
    projectDir: root,
    auditDir,
    options: qaAuditOptions,
  });
  if (!qaAudit.ok) {
    const codes = Object.keys(qaAudit.summaryByCode);
    return {
      checked: true,
      blocked: true,
      failure: {
        ok: false,
        code: 'DELIVERY_QA_REPORT_FAKE_GREEN_DETECTED',
        taskId,
        qaAudit,
        violations: qaAudit.violations,
        reason: `真机/QA 验证报告未通过防假绿门禁 (${codes.join(', ') || qaAudit.code})，共发现 ${qaAudit.violations.length} 项违规，禁止签发交付合格`,
      },
    };
  }
  return {
    checked: true,
    blocked: false,
    summary: {
      ok: true,
      reportCount: qaAudit.reportCount,
      auditedSources: qaAudit.auditedSources,
      violationCount: 0,
      summaryByCode: {},
      surfaceSummary: qaAudit.surfaceSummary,
      visualSummary: qaAudit.visualSummary,
      contentIntegritySummary: qaAudit.contentIntegritySummary,
      visualInspectionSummary: qaAudit.visualInspectionSummary,
    },
  };
}

const ROBOT_SCRIPT_EXT_RE = /\.(?:mjs|js|cjs|ts|py|ps1|sh|bat|cmd)$/i;
const APP_PLATFORM_ALIAS = {
  desktop: 'desktop',
  windows: 'desktop',
  'windows-desktop': 'desktop',
  win32: 'desktop',
  macos: 'desktop',
  linux: 'desktop',
  android: 'android',
  mobile: 'android',
  ios: 'android',
  web: 'web',
  browser: 'web',
  server: 'server',
  backend: 'server',
};

function readStudioProjectProfile(root) {
  const rootAbs = resolve(root);
  const profilePath = join(rootAbs, '.agents', 'studio-project.json');
  if (!existsSync(profilePath)) return null;
  try {
    const lst = lstatSync(profilePath);
    if (lst.isSymbolicLink()) return null;
    const realRoot = realpathSafe(rootAbs);
    const realFile = realpathSafe(profilePath);
    const rel = relative(realRoot, realFile);
    if (rel.startsWith('..') || isAbsolute(rel)) return null;
    const parsed = JSON.parse(readFileSync(profilePath, 'utf8'));
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function tokenizeShellCommand(cmdStr) {
  const s = String(cmdStr || '').trim();
  const tokens = [];
  let cur = '';
  let quote = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote) {
      if (ch === quote) {
        quote = '';
      } else if (ch === '\\' && quote === '"' && i + 1 < s.length && (s[i + 1] === '"' || s[i + 1] === '\\')) {
        cur += s[++i];
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur) {
        tokens.push(cur);
        cur = '';
      }
    } else {
      cur += ch;
    }
  }
  if (cur) tokens.push(cur);
  return tokens;
}

function normalizeAppPlatformName(raw) {
  const k = String(raw || '').trim().toLowerCase();
  return APP_PLATFORM_ALIAS[k] || null;
}

function inferRobotCommandPlatform(cmdStr) {
  const s = String(cmdStr || '').toLowerCase();
  const hits = [];
  if (/(?:android|mobile|apk|adb)/.test(s)) hits.push('android');
  if (/(?:desktop|windows|tauri|electron|win32)/.test(s)) hits.push('desktop');
  if (/(?:\bweb\b|browser)/.test(s)) hits.push('web');
  if (/(?:\bserver\b|backend)/.test(s)) hits.push('server');
  return hits.length === 1 ? hits[0] : 'all';
}

function isStubOrEmptyRobotScript(content) {
  const stripped = String(content || '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(?<!:)\/\/.*$/gm, '')
    .replace(/^[ \t]*(?:#|REM\b|::).*$/gim, '')
    .replace(/\r?\n/g, '\n');
  const lines = stripped
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
  const joined = lines.join('\n');
  if (joined.length < 20) return true;
  const meaningful = lines.filter(
    (l) =>
      !/^(?:import\b|export\b|['"]use strict['"];?|@echo\s+off|set\s+-[euo]|const\s+\w+\s*=\s*require\()/i.test(l),
  );
  if (meaningful.length === 0) return true;
  const hasRealAction = meaningful.some(
    (l) =>
      !/^(?:console\.(?:log|info|warn)|print|echo|Write-Host|process\.exit|exit|pass|return\b|true\b)/i.test(l),
  );
  return !hasRealAction;
}

function extractScriptPathTokenFromCommand(cmdStr) {
  const tokens = tokenizeShellCommand(cmdStr);
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (!tok || tok.startsWith('-')) continue;
    if (i === 0 && /^(?:node|node\.exe|tsx|python|python3|py|pwsh|pwsh\.exe|powershell|powershell\.exe|bash|sh|cmd|cmd\.exe|npm|pnpm|yarn|bun|npx)$/i.test(tok)) {
      continue;
    }
    if (ROBOT_SCRIPT_EXT_RE.test(tok)) {
      return tok;
    }
  }
  return null;
}

function readPackageScripts(root) {
  const pkgPath = join(root, 'package.json');
  if (!existsSync(pkgPath)) return {};
  try {
    const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
    return isPlainObject(pkg?.scripts) ? pkg.scripts : {};
  } catch {
    return {};
  }
}

function validateRobotCommandEntry(root, cmdStr, pkgScripts, depth = 0) {
  const trimmed = String(cmdStr || '').trim();
  if (!trimmed) return { ok: false, reason: 'EMPTY_COMMAND' };
  const skipHit = detectCliSkipFilter(trimmed);
  if (skipHit) return { ok: false, reason: `CONTAINS_CLI_SKIP_FILTER:${skipHit.matched}` };
  if (classifyAcceptanceCommand(trimmed) === 'STATIC_OR_UNIT') {
    return { ok: false, reason: 'STATIC_OR_UNIT_COMMAND_NOT_ROBOT' };
  }

  const pkgExecM = /^(?:(?:npm|pnpm|yarn|bun)\s+(?:exec|dlx|x)|npx|bunx)\s+(?:--\s+)?([\s\S]+)$/i.exec(trimmed);
  if (pkgExecM && depth < 3) {
    return validateRobotCommandEntry(root, pkgExecM[1].trim(), pkgScripts, depth + 1);
  }

  const pkgRunM = /^(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?([A-Za-z0-9:._-]+)(?:\s|$)/i.exec(trimmed);
  if (pkgRunM && depth < 3) {
    const scriptName = pkgRunM[1];
    if (!Object.prototype.hasOwnProperty.call(pkgScripts, scriptName)) {
      return { ok: false, reason: `PACKAGE_SCRIPT_MISSING:${scriptName}` };
    }
    const targetCmd = String(pkgScripts[scriptName] || '').trim();
    const nested = validateRobotCommandEntry(root, targetCmd, pkgScripts, depth + 1);
    if (!nested.ok) {
      return { ok: false, reason: `PACKAGE_SCRIPT_INVALID(${scriptName}):${nested.reason}` };
    }
    return { ok: true, resolvedScriptPath: nested.resolvedScriptPath || null, expandedCommand: targetCmd };
  }

  const scriptTok = extractScriptPathTokenFromCommand(trimmed);
  if (scriptTok) {
    const normTok = scriptTok.replace(/\\/g, '/').replace(/^\.\//, '');
    const absScript = isAbsolute(scriptTok) ? resolve(scriptTok) : resolve(root, normTok);
    const relFromRoot = relative(resolve(root), absScript);
    if (relFromRoot.startsWith('..') || isAbsolute(relFromRoot)) {
      return { ok: false, reason: `SCRIPT_PATH_OUTSIDE_PROJECT:${scriptTok}` };
    }
    if (!existsSync(absScript)) {
      return { ok: false, reason: `SCRIPT_FILE_MISSING:${normTok}` };
    }
    let st;
    try {
      st = statSync(absScript);
    } catch {
      return { ok: false, reason: `SCRIPT_UNREADABLE:${normTok}` };
    }
    if (!st.isFile()) {
      return { ok: false, reason: `SCRIPT_NOT_A_FILE:${normTok}` };
    }
    let content = '';
    try {
      content = readFileSync(absScript, 'utf8');
    } catch {
      return { ok: false, reason: `SCRIPT_UNREADABLE:${normTok}` };
    }
    if (isStubOrEmptyRobotScript(content)) {
      return { ok: false, reason: `EMPTY_OR_STUB_ROBOT_SCRIPT:${normTok}` };
    }
    return { ok: true, resolvedScriptPath: normTok };
  }

  if (classifyAcceptanceCommand(trimmed) === 'RUNTIME_PROBE') {
    return { ok: true, resolvedScriptPath: null };
  }
  return { ok: false, reason: 'NOT_A_RECOGNIZED_RUNTIME_ROBOT_COMMAND' };
}

export function inspectProjectFullAcceptRobot(projectDir, profileOverride = null) {
  const root = resolve(projectDir);
  const profile = profileOverride || readStudioProjectProfile(root);
  const rawEntries = [];
  const seenKey = new Set();

  const pushRaw = (cmd, platform, source) => {
    const text = typeof cmd === 'string' ? cmd.trim() : '';
    const plat = platform || inferRobotCommandPlatform(text);
    const key = `${plat}::${text}`;
    if (seenKey.has(key)) return;
    seenKey.add(key);
    rawEntries.push({ command: text, platform: plat, source });
  };

  if (isPlainObject(profile?.commands)) {
    const robotCfg = profile.commands.robot;
    if (typeof robotCfg === 'string') {
      pushRaw(robotCfg, null, 'commands.robot');
    } else if (Array.isArray(robotCfg)) {
      for (const item of robotCfg) pushRaw(item, null, 'commands.robot');
    } else if (isPlainObject(robotCfg)) {
      for (const [k, v] of Object.entries(robotCfg)) {
        const lk = String(k || '').toLowerCase();
        const plat = lk === 'all' || lk === 'general' ? 'all' : normalizeAppPlatformName(lk);
        if (!plat) continue;
        if (typeof v === 'string') pushRaw(v, plat, `commands.robot.${k}`);
        else if (Array.isArray(v)) {
          for (const item of v) pushRaw(item, plat, `commands.robot.${k}`);
        }
      }
    }

    const fullAcceptCfg = profile.commands.fullAccept;
    if (typeof fullAcceptCfg === 'string') pushRaw(fullAcceptCfg, null, 'commands.fullAccept');
    else if (Array.isArray(fullAcceptCfg)) {
      for (const item of fullAcceptCfg) pushRaw(item, null, 'commands.fullAccept');
    }

    const acceptCfg = profile.commands.accept;
    if (typeof acceptCfg === 'string') pushRaw(acceptCfg, null, 'commands.accept');
    else if (Array.isArray(acceptCfg)) {
      for (const item of acceptCfg) pushRaw(item, null, 'commands.accept');
    }

    const byPlatCfg = profile.commands.fullAcceptByPlatform;
    if (isPlainObject(byPlatCfg)) {
      for (const [k, v] of Object.entries(byPlatCfg)) {
        const plat = normalizeAppPlatformName(k);
        if (!plat) continue;
        if (typeof v === 'string') pushRaw(v, plat, `commands.fullAcceptByPlatform.${k}`);
        else if (Array.isArray(v)) {
          for (const item of v) pushRaw(item, plat, `commands.fullAcceptByPlatform.${k}`);
        }
      }
    }
  }

  const pkgScripts = readPackageScripts(root);
  const validEntries = [];
  const invalidEntries = [];
  const byPlatform = { all: [], desktop: [], android: [], web: [], server: [] };

  for (const entry of rawEntries) {
    const check = validateRobotCommandEntry(root, entry.command, pkgScripts);
    if (check.ok) {
      const validItem = {
        ...entry,
        ...(check.resolvedScriptPath ? { scriptPath: check.resolvedScriptPath } : {}),
        ...(check.expandedCommand ? { expandedCommand: check.expandedCommand } : {}),
      };
      validEntries.push(validItem);
      const bucket = byPlatform[entry.platform] || byPlatform.all;
      bucket.push(validItem);
    } else {
      invalidEntries.push({ ...entry, reason: check.reason });
    }
  }

  return {
    configured: rawEntries.length > 0,
    totalConfigured: rawEntries.length,
    validEntries,
    invalidEntries,
    byPlatform,
  };
}

function hasReleaseOrCandidateBuildCommand(profile) {
  if (!isPlainObject(profile?.commands)) return false;
  for (const key of ['release', 'candidateBuild']) {
    const v = profile.commands[key];
    if (typeof v === 'string' && v.trim()) return true;
    if (Array.isArray(v) && v.some((x) => typeof x === 'string' && x.trim())) return true;
  }
  return false;
}

function detectProjectApplicationPlatforms(root, profile = null) {
  const plats = new Set();
  for (const p of probePlatformsFromRepo(root)) {
    const norm = normalizeAppPlatformName(p);
    if (norm) plats.add(norm);
  }
  if (existsSync(join(root, 'apps', 'desktop')) || existsSync(join(root, 'electron'))) plats.add('desktop');
  if (existsSync(join(root, 'apps', 'android')) || existsSync(join(root, 'apps', 'android_app'))) plats.add('android');
  if (existsSync(join(root, 'Dockerfile')) || existsSync(join(root, 'docker-compose.yml'))) plats.add('server');

  if (isPlainObject(profile)) {
    for (const arr of [profile.platforms, profile.targetPlatforms]) {
      if (!Array.isArray(arr)) continue;
      for (const item of arr) {
        const norm = normalizeAppPlatformName(item);
        if (norm) plats.add(norm);
      }
    }
    const stack = Array.isArray(profile.techStack) ? profile.techStack.map((x) => String(x || '').toLowerCase()) : [];
    if (stack.some((t) => /(?:tauri|electron|flutter|webview|wpf|winforms|qt|win32)/i.test(t))) plats.add('desktop');
    if (stack.some((t) => /(?:android|kotlin|jetpack|adb|apk)/i.test(t))) plats.add('android');
    if (stack.some((t) => /(?:react|vue|svelte|next\.js|nuxt|browser|web\b)/i.test(t))) plats.add('web');
    if (stack.some((t) => /(?:express|fastify|nestjs|fastapi|django|flask|spring|backend|server)/i.test(t))) plats.add('server');

    const byPlat = profile?.commands?.fullAcceptByPlatform;
    if (isPlainObject(byPlat)) {
      for (const [k, v] of Object.entries(byPlat)) {
        const norm = normalizeAppPlatformName(k);
        if (norm && ((typeof v === 'string' && v.trim()) || (Array.isArray(v) && v.some((x) => String(x || '').trim())))) {
          plats.add(norm);
        }
      }
    }
    if (isPlainObject(profile?.commands?.robot)) {
      for (const [k, v] of Object.entries(profile.commands.robot)) {
        const norm = normalizeAppPlatformName(k);
        if (norm && ((typeof v === 'string' && v.trim()) || (Array.isArray(v) && v.some((x) => String(x || '').trim())))) {
          plats.add(norm);
        }
      }
    }
  }
  return [...plats];
}

function resolveProjectRobotRequirement(root, override = undefined) {
  const profile = readStudioProjectProfile(root);
  const robotReadiness = inspectProjectFullAcceptRobot(root, profile);
  const appPlatforms = detectProjectApplicationPlatforms(root, profile);
  const hasReleaseOrCandidate = hasReleaseOrCandidateBuildCommand(profile);
  const required =
    override === true ||
    (override !== false &&
      Boolean(profile) &&
      (robotReadiness.configured || appPlatforms.length > 0 || hasReleaseOrCandidate));
  return { profile, robotReadiness, appPlatforms, hasReleaseOrCandidate, required };
}

function hasRealAndroidDeviceEvidence(doc) {
  if (!doc || typeof doc !== 'object') return false;
  const visited = new WeakSet();
  let hasRealDeviceSerial = false;
  let hasRuntimeSignal = false;
  const isAndroidDoc =
    isPlainObject(doc) &&
    ((typeof doc.platform === 'string' && /android/i.test(doc.platform)) ||
      (Array.isArray(doc.coveredPlatforms) && doc.coveredPlatforms.some((p) => /android/i.test(String(p || '')))));

  const scan = (node, inheritedPass) => {
    if (!node || typeof node !== 'object' || visited.has(node)) return;
    visited.add(node);
    if (Array.isArray(node)) {
      for (const item of node) scan(item, inheritedPass);
      return;
    }
    const claimedPass = resolveNodeClaimedPass(node, inheritedPass);
    const skipped =
      node.skipped === true ||
      node.isSkipped === true ||
      node.bypassed === true ||
      node.executed === false ||
      node.ran === false ||
      node.tested === false;
    if (!claimedPass || skipped) return;

    if (hasPositiveViewportOrGfxMetric(node)) {
      hasRuntimeSignal = true;
    }
    for (const evKey of ['runtimeEvidence', 'runtimeProof', 'deviceEvidence']) {
      const evObj = node[evKey];
      if (isPlainObject(evObj)) {
        for (const [ek, ev] of Object.entries(evObj)) {
          if (ANDROID_STRICT_DEVICE_KEYS.has(ek) && isNonPlaceholderString(ev)) {
            hasRealDeviceSerial = true;
          }
          if (ek === 'deviceId' && isAndroidDoc && isNonPlaceholderString(ev)) {
            hasRealDeviceSerial = true;
          }
        }
        if (hasPositiveRuntimeEvidenceObject(evObj)) hasRuntimeSignal = true;
      }
    }
    for (const [k, v] of Object.entries(node)) {
      if (ANDROID_STRICT_DEVICE_KEYS.has(k) && isNonPlaceholderString(v)) {
        hasRealDeviceSerial = true;
      }
      if (k === 'deviceId' && isAndroidDoc && isNonPlaceholderString(v)) {
        hasRealDeviceSerial = true;
      }
      if (RUNTIME_TELEMETRY_POS_KEYS.has(k) && typeof v === 'number' && Number.isFinite(v) && v > 0) {
        hasRuntimeSignal = true;
      }
      if (
        (k === 'command' || k === 'cmd') &&
        typeof v === 'string' &&
        /(?:\badb\b(?:\s+-s\s+\S+)?\s+(?:shell|install|am\s+instrument|dumpsys|uiautomator)\b|\b(?::[\w:-]+:)?connected[A-Za-z0-9_]*AndroidTest\b)/i.test(v)
      ) {
        hasRuntimeSignal = true;
      }
      if (v && typeof v === 'object') scan(v, claimedPass);
    }
  };
  scan(doc, resolveNodeClaimedPass(doc, true));
  return hasRealDeviceSerial && hasRuntimeSignal;
}

const RECEIPT_FUTURE_SKEW_MS = 5_000;

function extractReceiptQaReportPaths(rDoc, rootAbs) {
  const raw = [];
  if (Array.isArray(rDoc?.qaReportPaths)) {
    for (const p of rDoc.qaReportPaths) {
      if (typeof p === 'string' && p.trim()) raw.push(p.trim());
    }
  }
  for (const k of ['qaReportPath', 'reportPath']) {
    if (typeof rDoc?.[k] === 'string' && rDoc[k].trim()) raw.push(rDoc[k].trim());
  }
  return [...new Set(raw.map((p) => (isAbsolute(p) ? resolve(p) : resolve(rootAbs, p))))];
}

function commandMatchesRegisteredRobot(cmdStr, validRobotEntries = []) {
  const norm = String(cmdStr || '').trim().replace(/\s+/g, ' ');
  if (!norm || !Array.isArray(validRobotEntries) || validRobotEntries.length === 0) return false;
  for (const entry of validRobotEntries) {
    const regCmd = String(entry?.command || '').trim().replace(/\s+/g, ' ');
    if (regCmd && (norm === regCmd || norm.startsWith(`${regCmd} `))) return true;
    const expCmd = String(entry?.expandedCommand || '').trim().replace(/\s+/g, ' ');
    if (expCmd && (norm === expCmd || norm.startsWith(`${expCmd} `))) return true;
    const scriptRel = String(entry?.scriptPath || '').trim().replace(/\\/g, '/');
    if (scriptRel && norm.replace(/\\/g, '/').includes(scriptRel)) return true;
  }
  return false;
}

function validateRuntimeReceiptCore(
  rDoc,
  {
    root,
    auditDir = '',
    passDoc = null,
    currentHashes = null,
    maxSourceMtimeMs = 0,
    qaAuditOptions = {},
    mode = 'binding',
    validRobotEntries = [],
    nowMs = Date.now(),
  } = {},
) {
  const rootAbs = resolve(root);
  if (!isPlainObject(rDoc)) return { ok: false, reason: 'RECEIPT_NON_OBJECT' };
  if (
    rDoc.ok !== true ||
    Number(rDoc.exitCode) !== 0 ||
    rDoc.invalidated === true ||
    Boolean(rDoc.abortedSignal) ||
    rDoc.timedOut === true ||
    rDoc.fatalOutputHit === true
  ) {
    return { ok: false, reason: 'RECEIPT_NOT_PASS_OR_ABORTED' };
  }

  let verifiedAtMs = 0;
  if (rDoc.verifiedAtMs !== undefined && rDoc.verifiedAtMs !== null) {
    const ts = Number(rDoc.verifiedAtMs);
    if (!Number.isFinite(ts) || ts <= 0) {
      return { ok: false, reason: 'RECEIPT_INVALID_TIMESTAMP' };
    }
    if (ts > nowMs + RECEIPT_FUTURE_SKEW_MS) {
      return { ok: false, reason: 'RECEIPT_FUTURE_TIMESTAMP' };
    }
    verifiedAtMs = ts;
  }
  if (typeof rDoc.verifiedAt === 'string' && rDoc.verifiedAt.trim()) {
    const parsedIso = Date.parse(rDoc.verifiedAt);
    if (Number.isFinite(parsedIso) && parsedIso > nowMs + RECEIPT_FUTURE_SKEW_MS) {
      return { ok: false, reason: 'RECEIPT_FUTURE_TIMESTAMP' };
    }
    if (!verifiedAtMs && Number.isFinite(parsedIso) && parsedIso > 0) {
      verifiedAtMs = parsedIso;
    }
  }

  const hasManifest = typeof rDoc.manifestSha256 === 'string' && rDoc.manifestSha256.trim().length >= 8;
  if (hasManifest && passDoc?.manifestSha256 && rDoc.manifestSha256 !== passDoc.manifestSha256) {
    return { ok: false, reason: 'RECEIPT_MANIFEST_DRIFT' };
  }
  if (isPlainObject(rDoc.frozenFiles) && currentHashes && diffHashMaps(rDoc.frozenFiles, currentHashes).drifted.length > 0) {
    return { ok: false, reason: 'RECEIPT_FROZEN_FILES_DRIFT' };
  }
  if (!hasManifest && verifiedAtMs > 0 && maxSourceMtimeMs > 0 && maxSourceMtimeMs > verifiedAtMs + 1500) {
    return { ok: false, reason: 'RECEIPT_STALE_SOURCE_DRIFT' };
  }
  const hasFreshnessBinding =
    hasManifest ||
    (typeof rDoc.treeDigest === 'string' && rDoc.treeDigest.trim().length >= 8) ||
    (typeof rDoc.integritySig === 'string' && rDoc.integritySig.trim().length >= 8) ||
    (typeof rDoc.signature === 'string' && rDoc.signature.trim().length >= 8);
  if (!hasFreshnessBinding) {
    return { ok: false, reason: 'RECEIPT_MISSING_FRESHNESS_BINDING' };
  }

  for (const key of ['command', 'cmd', 'execCommand', 'verifyCommand']) {
    if (!Object.prototype.hasOwnProperty.call(rDoc, key)) continue;
    const val = rDoc[key];
    const validVal =
      (typeof val === 'string' && val.trim().length > 0) ||
      (Array.isArray(val) && val.length > 0 && val.some((x) => typeof x === 'string' && x.trim().length > 0));
    if (!validVal) {
      return { ok: false, reason: 'RECEIPT_EMPTY_COMMAND' };
    }
  }

  const cmdItems = extractCommandStringsFromNode(rDoc, 'receipt');
  const effectiveMode = mode === 'full-accept' || /^full-accept$/i.test(String(rDoc.scope || '').trim()) ? 'full-accept' : 'binding';
  if (effectiveMode === 'full-accept' && cmdItems.length === 0) {
    return { ok: false, reason: 'RECEIPT_MISSING_COMMAND' };
  }

  for (const rc of cmdItems) {
    const skipHit = detectCliSkipFilter(rc.command);
    if (skipHit) {
      return { ok: false, reason: `RECEIPT_COMMAND_HAS_CLI_SKIP_FILTER:${skipHit.matched}`, command: rc.command };
    }
    const kind = classifyAcceptanceCommand(rc.command);
    if (kind === 'STATIC_OR_UNIT') {
      return { ok: false, reason: 'RECEIPT_COMMAND_IS_STATIC_OR_UNIT', command: rc.command };
    }
    if (NOOP_SHELL_CMD_RE.test(rc.command)) {
      return { ok: false, reason: 'RECEIPT_COMMAND_IS_NOOP_SHELL', command: rc.command };
    }
  }

  const primaryCmd = cmdItems[0]?.command || '';
  if (effectiveMode === 'full-accept') {
    const primaryKind = classifyAcceptanceCommand(primaryCmd);
    if (primaryKind !== 'RUNTIME_PROBE' && !commandMatchesRegisteredRobot(primaryCmd, validRobotEntries)) {
      return { ok: false, reason: 'RECEIPT_COMMAND_NOT_RUNTIME_PROBE', command: primaryCmd };
    }
  }

  if (isPlainObject(rDoc.qaAudit) && (rDoc.qaAudit.ok !== true || Number(rDoc.qaAudit.violationCount ?? 0) > 0)) {
    return { ok: false, reason: 'RECEIPT_QA_AUDIT_FAILED', command: primaryCmd };
  }

  const resolvedReportPaths = extractReceiptQaReportPaths(rDoc, rootAbs);
  const loadedQaDocs = [];
  if (resolvedReportPaths.length > 0) {
    const missingReports = resolvedReportPaths.filter((p) => !existsSync(p));
    if (missingReports.length > 0) {
      return { ok: false, reason: `RECEIPT_QA_REPORT_MISSING:${missingReports.join(',')}`, command: primaryCmd };
    }
    for (const rp of resolvedReportPaths) {
      let linkedDoc;
      try {
        linkedDoc = JSON.parse(readFileSync(rp, 'utf8'));
      } catch {
        return { ok: false, reason: `RECEIPT_QA_REPORT_INVALID_JSON:${rp}`, command: primaryCmd };
      }
      if (!isPlainObject(linkedDoc)) {
        return { ok: false, reason: `RECEIPT_QA_REPORT_NON_OBJECT:${rp}`, command: primaryCmd };
      }
      if (isQaReportExplicitlyFailed(linkedDoc)) {
        return { ok: false, reason: `RECEIPT_QA_REPORT_NOT_PASSED:${rp}`, command: primaryCmd };
      }
      loadedQaDocs.push(linkedDoc);
    }
    const liveQaAudit = auditQaReport({
      reportPaths: resolvedReportPaths,
      projectDir: rootAbs,
      auditDir,
      options: { ...qaAuditOptions, requireStructuredRuntimeEvidence: true },
    });
    if (!liveQaAudit.ok || liveQaAudit.violationCount > 0) {
      return {
        ok: false,
        reason: `RECEIPT_QA_REPORT_FAKE_GREEN:${Object.keys(liveQaAudit.summaryByCode).join(',') || liveQaAudit.code}`,
        command: primaryCmd,
      };
    }
  } else if (effectiveMode === 'full-accept') {
    if (Number(rDoc.schema || 0) < 4) {
      return { ok: false, reason: 'RECEIPT_LEGACY_SCHEMA_REQUIRES_VERIFIED_QA_REPORT', command: primaryCmd };
    }
    const selfDoc = { ...rDoc, scope: 'full-accept' };
    delete selfDoc.qaAudit;
    const selfAudit = auditQaReport({
      reports: [{ source: 'receipt-inline', data: selfDoc }],
      projectDir: rootAbs,
      auditDir,
      options: { ...qaAuditOptions, requireStructuredRuntimeEvidence: true },
    });
    if (!selfAudit.ok || selfAudit.violationCount > 0) {
      return {
        ok: false,
        reason: `RECEIPT_MISSING_VERIFIED_QA_EVIDENCE:${Object.keys(selfAudit.summaryByCode).join(',') || selfAudit.code}`,
        command: primaryCmd,
      };
    }
  }

  return {
    ok: true,
    command: primaryCmd,
    verifiedAtMs,
    resolvedReportPaths,
    loadedQaDocs,
  };
}

function evaluateFullAcceptRobotReceipts({
  root,
  auditDir,
  passDoc,
  currentHashes,
  impactedPlatforms = [],
  validRobotEntries = [],
  qaAuditOptions = {},
}) {
  const rootAbs = resolve(root);
  const dirs = [...new Set([resolve(auditDir), join(rootAbs, '.audit')].filter((d) => existsSync(d)))];
  const candidateFiles = [];
  const seenFiles = new Set();
  for (const d of dirs) {
    let names = [];
    try {
      names = readdirSync(d);
    } catch {
      continue;
    }
    for (const name of names) {
      if (!/^runtime-verify-full-accept(?:-[a-z0-9_-]+)?\.json$/i.test(name)) continue;
      const full = join(d, name);
      const key = normalizePathKey(full);
      if (seenFiles.has(key)) continue;
      seenFiles.add(key);
      let st;
      try {
        st = lstatSync(full);
      } catch {
        continue;
      }
      if (st.isSymbolicLink() || !st.isFile()) continue;
      candidateFiles.push({ path: full, name, mtimeMs: st.mtimeMs });
    }
  }

  if (candidateFiles.length === 0) {
    return {
      ok: false,
      code: 'DELIVERY_MISSING_OR_INVALID_FULL_ACCEPT_RECEIPT',
      validReceipts: [],
      rejectedReceipts: [],
      coveredPlatforms: new Set(),
      coversPlatform: () => false,
      reason: '缺少全功能检测机器人真回执 (.audit/runtime-verify-full-accept*.json)，禁止签发交付合格',
    };
  }

  let maxSourceMtimeMs = 0;
  for (const rel of Object.keys(currentHashes || {})) {
    try {
      const m = statSync(join(rootAbs, rel)).mtimeMs;
      if (m > maxSourceMtimeMs) maxSourceMtimeMs = m;
    } catch {}
  }

  const validReceipts = [];
  const rejectedReceipts = [];
  const coveredPlatforms = new Set();
  const nowMs = Date.now();

  for (const fileItem of candidateFiles) {
    let rDoc;
    try {
      rDoc = JSON.parse(readFileSync(fileItem.path, 'utf8'));
    } catch {
      rejectedReceipts.push({ path: fileItem.path, reason: 'RECEIPT_INVALID_JSON' });
      continue;
    }
    const coreCheck = validateRuntimeReceiptCore(rDoc, {
      root: rootAbs,
      auditDir,
      passDoc,
      currentHashes,
      maxSourceMtimeMs,
      qaAuditOptions,
      mode: 'full-accept',
      validRobotEntries,
      nowMs,
    });
    if (!coreCheck.ok) {
      rejectedReceipts.push({
        path: fileItem.path,
        reason: coreCheck.reason,
        ...(coreCheck.command ? { command: coreCheck.command } : {}),
      });
      continue;
    }

    const cmdStr = coreCheck.command;
    const recPlatforms = new Set();
    const platStr = typeof rDoc.platform === 'string' ? rDoc.platform.trim().toLowerCase() : '';
    if (platStr === 'full-accept') {
      recPlatforms.add('all');
    } else if (platStr.startsWith('full-accept-')) {
      const norm = normalizeAppPlatformName(platStr.slice('full-accept-'.length));
      if (norm) recPlatforms.add(norm);
    } else {
      const norm = normalizeAppPlatformName(platStr);
      if (norm) recPlatforms.add(norm);
    }
    if (Array.isArray(rDoc.coveredPlatforms)) {
      for (const cp of rDoc.coveredPlatforms) {
        const norm = normalizeAppPlatformName(cp);
        if (norm) recPlatforms.add(norm);
      }
    }
    const inferredPlat = inferRobotCommandPlatform(cmdStr);
    if (inferredPlat !== 'all') recPlatforms.add(inferredPlat);

    const androidEvidenceOk =
      rDoc.androidRuntimeEvidenceOk !== false &&
      (coreCheck.loadedQaDocs.some((d) => hasRealAndroidDeviceEvidence(d)) || hasRealAndroidDeviceEvidence(rDoc));

    for (const p of recPlatforms) coveredPlatforms.add(p);
    validReceipts.push({
      path: fileItem.path,
      schema: rDoc.schema || null,
      command: cmdStr,
      platform: rDoc.platform || null,
      coveredPlatforms: [...recPlatforms],
      qaReportPaths: coreCheck.resolvedReportPaths,
      androidRuntimeEvidenceOk: androidEvidenceOk,
      verifiedAtMs: coreCheck.verifiedAtMs || fileItem.mtimeMs,
    });
  }

  if (validReceipts.length === 0) {
    return {
      ok: false,
      code: 'DELIVERY_MISSING_OR_INVALID_FULL_ACCEPT_RECEIPT',
      validReceipts: [],
      rejectedReceipts,
      coveredPlatforms,
      coversPlatform: () => false,
      reason: `全功能检测机器人回执全部无效或未通过反假绿终审 (${rejectedReceipts.map((r) => `${basename(r.path)}:${r.reason}`).join('; ')})`,
    };
  }

  const coversPlatform = (plat) => {
    const norm = normalizeAppPlatformName(plat);
    if (!norm) return validReceipts.length > 0;
    if (norm === 'android') {
      return validReceipts.some(
        (r) =>
          (r.coveredPlatforms.includes('android') || r.coveredPlatforms.includes('all')) &&
          r.androidRuntimeEvidenceOk === true,
      );
    }
    return coveredPlatforms.has(norm) || coveredPlatforms.has('all');
  };

  const requiredAppPlatforms = [...new Set(impactedPlatforms.map(normalizeAppPlatformName).filter(Boolean))];
  const uncoveredAppPlatforms = requiredAppPlatforms.filter((plat) => !coversPlatform(plat));
  if (uncoveredAppPlatforms.length > 0) {
    const hasMissingAndroid = uncoveredAppPlatforms.includes('android');
    return {
      ok: false,
      code: 'DELIVERY_MISSING_OR_INVALID_FULL_ACCEPT_RECEIPT',
      validReceipts,
      rejectedReceipts,
      coveredPlatforms,
      uncoveredAppPlatforms,
      coversPlatform,
      reason: hasMissingAndroid
        ? `受影响应用平台未获有效全功能回执覆盖 (${uncoveredAppPlatforms.join(', ')})，且 Android 端必须具备真实设备标识与运行证据（严禁仅凭布尔开关放行）`
        : `受影响应用平台未获有效全功能检测机器人回执覆盖 (${uncoveredAppPlatforms.join(', ')})`,
    };
  }

  return {
    ok: true,
    validReceipts,
    rejectedReceipts,
    coveredPlatforms,
    coversPlatform,
    summary: {
      ok: true,
      validReceiptCount: validReceipts.length,
      receipts: validReceipts.map((r) => ({
        path: r.path,
        schema: r.schema,
        command: r.command,
        coveredPlatforms: r.coveredPlatforms,
        androidRuntimeEvidenceOk: r.androidRuntimeEvidenceOk,
      })),
    },
  };
}

export function auditOrBootstrapVerifySkill({
  projectDir,
  appName = '',
  entryRelPath = '',
  expectedSubcommand = '',
  bootstrapIfMissing = false,
  updateOnDrift = false,
  scanFakeGreenScripts = true,
  scriptPaths = [],
  requireRobot = false,
}) {
  if (!projectDir) throw new Error('VERIFY_SKILL_PROJECT_REQUIRED');
  const root = resolve(projectDir);
  const { robotReadiness, appPlatforms, required: shouldRequireRobot } = resolveProjectRobotRequirement(
    root,
    requireRobot ? true : undefined,
  );
  const buildMissingRobotFailure = (basePayload) => ({
    ...basePayload,
    ok: false,
    code: 'MISSING_FULL_ACCEPT_ROBOT',
    robotReadiness,
    appPlatforms,
    reason:
      robotReadiness.invalidEntries.length > 0
        ? `已登记的全功能检测机器人配置无效 (${robotReadiness.invalidEntries.map((x) => `${x.command}:${x.reason}`).join('; ')})`
        : '应用型项目缺少有效的全功能检测机器人配置 (commands.robot / commands.fullAccept)',
    fixHint:
      '请在 .agents/studio-project.json 的 commands.robot 或 commands.fullAccept 中登记真实存在、非空壳且非纯单测的全功能检测机器人脚本并落地对应脚本文件。',
  });
  const resolvedApp =
    appName ||
    basename(root)
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '') ||
    'app';
  const skillsBase = join(root, '.agents', 'skills');
  let skillDir = join(skillsBase, `verify-${resolvedApp}`);
  if (!existsSync(skillDir) && existsSync(skillsBase)) {
    const existing = readdirSync(skillsBase).find((d) => d.startsWith('verify-'));
    if (existing) skillDir = join(skillsBase, existing);
  }

  let detectedEntry = entryRelPath ? entryRelPath.replace(/\\/g, '/') : '';
  if (!detectedEntry) {
    if (existsSync(join(root, 'package.json'))) {
      try {
        const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
        if (typeof pkg.bin === 'string') detectedEntry = pkg.bin.replace(/^\.\//, '');
        else if (pkg.bin && typeof pkg.bin === 'object') {
          const firstBin = Object.values(pkg.bin)[0];
          if (typeof firstBin === 'string') detectedEntry = firstBin.replace(/^\.\//, '');
        }
      } catch {}
    }
    if (!detectedEntry && existsSync(join(root, 'bin'))) {
      const bf = readdirSync(join(root, 'bin')).find((f) => /\.(?:mjs|js|cjs|ts)$/.test(f));
      if (bf) detectedEntry = `bin/${bf}`;
    }
    if (!detectedEntry) {
      const sf = existsSync(join(root, 'src'))
        ? readdirSync(join(root, 'src')).find((f) => /\.(?:mjs|js|cjs|ts)$/.test(f))
        : null;
      if (sf) detectedEntry = `src/${sf}`;
    }
  }

  const skillMdPath = join(skillDir, 'SKILL.md');
  const featureMapPath = join(skillDir, 'features', 'README.md');
  const helperScriptRel = `scripts/verify-${resolvedApp}.mjs`;
  const helperScriptAbs = join(root, helperScriptRel);

  if (!existsSync(skillMdPath)) {
    if (!bootstrapIfMissing) {
      return { ok: false, exists: false, code: 'VERIFY_SKILL_MISSING', detectedEntry, robotReadiness };
    }
    mkdirSync(join(skillDir, 'features'), { recursive: true });
    mkdirSync(dirname(helperScriptAbs), { recursive: true });
    const subcmd = expectedSubcommand || '--help';
    writeFileSync(
      skillMdPath,
      [
        `---`,
        `name: verify-${resolvedApp}`,
        `description: 本地项目 ${resolvedApp} 真机/真实入口验证与功能地图`,
        `---`,
        `# Launch & Doctor`,
        `- Entry: \`${detectedEntry || 'node --test'}\``,
        `- ActiveSubcommand: \`${subcmd}\``,
        `- Helper: \`node ${helperScriptRel} doctor\``,
        `# Drive & Evidence`,
        `- 驱动真实入口，读回产出文件与退出码，证据写入 \`.audit/verify-${resolvedApp}-evidence.json\``,
        `# Cleanup`,
        `- 仅清理一次性临时沙箱目录，保留证据文件`,
      ].join('\n') + '\n',
      'utf8',
    );
    writeFileSync(
      featureMapPath,
      [
        `# ${resolvedApp} 用户视角功能地图`,
        `- 核心入口文件: \`${detectedEntry || 'N/A'}\``,
        `- 当前验证子命令: \`${subcmd}\``,
        `- 自动化驱动脚本: \`${helperScriptRel}\``,
      ].join('\n') + '\n',
      'utf8',
    );
    if (!existsSync(helperScriptAbs)) {
      writeFileSync(
        helperScriptAbs,
        [
          `import { existsSync, mkdirSync, writeFileSync } from 'node:fs';`,
          `import { spawnSync } from 'node:child_process';`,
          `import { join, resolve } from 'node:path';`,
          `const root = resolve(import.meta.dirname, '..');`,
          `const entry = ${JSON.stringify(detectedEntry)};`,
          `const sub = ${JSON.stringify(subcmd)};`,
          `if (entry && !existsSync(join(root, entry))) { console.error('ENTRY_MISSING:' + entry); process.exit(1); }`,
          `const run = entry ? spawnSync(process.execPath, [join(root, entry), sub], { cwd: root, encoding: 'utf8' }) : { status: 0, stdout: 'ok' };`,
          `mkdirSync(join(root, '.audit'), { recursive: true });`,
          `writeFileSync(join(root, '.audit', 'verify-${resolvedApp}-evidence.json'), JSON.stringify({ ok: run.status === 0, entry, sub, stdout: run.stdout }, null, 2));`,
          `process.exit(run.status ?? 0);`,
        ].join('\n') + '\n',
        'utf8',
      );
    }
    const bootResult = {
      ok: true,
      exists: true,
      bootstrapped: true,
      skillMdPath,
      featureMapPath,
      helperScriptRel,
      detectedEntry,
      robotReadiness,
    };
    if (shouldRequireRobot && robotReadiness.validEntries.length === 0) {
      return buildMissingRobotFailure(bootResult);
    }
    return bootResult;
  }

  const skillText = readFileSync(skillMdPath, 'utf8');
  const mapText = existsSync(featureMapPath) ? readFileSync(featureMapPath, 'utf8') : '';
  const drifts = [];
  const entryMatch = /Entry:\s*`([^`]+)`/.exec(skillText);
  const recordedEntry = entryMatch ? entryMatch[1].trim() : '';
  if (recordedEntry && recordedEntry !== 'node --test' && !existsSync(join(root, recordedEntry))) {
    drifts.push(`ENTRY_PATH_MISSING:${recordedEntry}`);
  }
  if (detectedEntry && recordedEntry && recordedEntry !== 'node --test' && recordedEntry !== detectedEntry) {
    drifts.push(`ENTRY_CHANGED:${recordedEntry}->${detectedEntry}`);
  }
  const subMatch = /ActiveSubcommand:\s*`([^`]+)`/.exec(skillText);
  const recordedSub = subMatch ? subMatch[1].trim() : '';
  if (expectedSubcommand && recordedSub && recordedSub !== expectedSubcommand) {
    drifts.push(`SUBCOMMAND_CHANGED:${recordedSub}->${expectedSubcommand}`);
  }
  if (detectedEntry && existsSync(join(root, detectedEntry)) && recordedSub && recordedSub !== '--help') {
    const srcText = readFileSync(join(root, detectedEntry), 'utf8');
    if (!srcText.includes(recordedSub)) {
      drifts.push(`SUBCOMMAND_NOT_FOUND_IN_ENTRY:${recordedSub}`);
    }
  }

  if (drifts.length > 0 && updateOnDrift) {
    const nextEntry = detectedEntry || recordedEntry;
    const nextSub = expectedSubcommand || recordedSub || '--help';
    const nextSkill = skillText
      .replace(/Entry:\s*`[^`]+`/, `Entry: \`${nextEntry}\``)
      .replace(/ActiveSubcommand:\s*`[^`]+`/, `ActiveSubcommand: \`${nextSub}\``);
    writeFileSync(skillMdPath, nextSkill, 'utf8');
    if (existsSync(featureMapPath)) {
      const nextMap = mapText
        .replace(/核心入口文件:\s*`[^`]+`/, `核心入口文件: \`${nextEntry}\``)
        .replace(/当前验证子命令:\s*`[^`]+`/, `当前验证子命令: \`${nextSub}\``);
      writeFileSync(featureMapPath, nextMap, 'utf8');
    }
    if (existsSync(helperScriptAbs)) {
      const helperText = readFileSync(helperScriptAbs, 'utf8')
        .replace(/const entry = .*?;/, `const entry = ${JSON.stringify(nextEntry)};`)
        .replace(/const sub = .*?;/, `const sub = ${JSON.stringify(nextSub)};`);
      writeFileSync(helperScriptAbs, helperText, 'utf8');
    }
    const scriptAudit = scanFakeGreenScripts ? scanVerifyScriptsForFakeGreen({ projectDir: root, scriptPaths }) : null;
    if (scriptAudit && !scriptAudit.ok) {
      return {
        ok: false,
        exists: true,
        updated: true,
        code: 'VERIFY_SCRIPT_FAKE_GREEN_RISK',
        previousDrifts: drifts,
        skillMdPath,
        featureMapPath,
        helperScriptRel,
        scriptAudit,
        robotReadiness,
      };
    }
    const updatedRes = {
      ok: true,
      exists: true,
      updated: true,
      previousDrifts: drifts,
      skillMdPath,
      featureMapPath,
      helperScriptRel,
      ...(scriptAudit ? { scriptAudit } : {}),
      robotReadiness,
    };
    if (shouldRequireRobot && robotReadiness.validEntries.length === 0) {
      return buildMissingRobotFailure(updatedRes);
    }
    return updatedRes;
  }

  const scriptAudit = scanFakeGreenScripts ? scanVerifyScriptsForFakeGreen({ projectDir: root, scriptPaths }) : null;
  if (drifts.length > 0) {
    return {
      ok: false,
      exists: true,
      code: 'FEATURE_MAP_DRIFT_DETECTED',
      drifts,
      skillMdPath,
      featureMapPath,
      helperScriptRel: existsSync(helperScriptAbs) ? helperScriptRel : null,
      ...(scriptAudit ? { scriptAudit } : {}),
      robotReadiness,
    };
  }

  if (scriptAudit && !scriptAudit.ok) {
    return {
      ok: false,
      exists: true,
      code: 'VERIFY_SCRIPT_FAKE_GREEN_RISK',
      drifts,
      skillMdPath,
      featureMapPath,
      helperScriptRel: existsSync(helperScriptAbs) ? helperScriptRel : null,
      scriptAudit,
      robotReadiness,
    };
  }

  const okRes = {
    ok: true,
    exists: true,
    code: 'OK',
    drifts,
    skillMdPath,
    featureMapPath,
    helperScriptRel: existsSync(helperScriptAbs) ? helperScriptRel : null,
    ...(scriptAudit ? { scriptAudit } : {}),
    robotReadiness,
  };
  if (shouldRequireRobot && robotReadiness.validEntries.length === 0) {
    return buildMissingRobotFailure(okRes);
  }
  return okRes;
}

export function buildBossDeliveryReport({
  outcomeSummary,
  passedTestsCount,
  manifestSha256,
  cleanReplayVerified = false,
  evidencePath,
  unverifiedItems = [],
  pendingDecisions = [],
  deferredRequirements = [],
  deferredPlatforms = [],
}) {
  const line1 = `成品交付：${scrubText(outcomeSummary)}（保持原有成熟操作习惯，零新增按钮/确认/开关/固定等待）。`;
  const unverifiedNote =
    Array.isArray(unverifiedItems) && unverifiedItems.length > 0
      ? `；未测/受限项：${unverifiedItems.join('、')}`
      : '';
  const deferredParts = [];
  if (Array.isArray(deferredRequirements) && deferredRequirements.length > 0) {
    deferredParts.push(`延后需求 ${deferredRequirements.map((d) => `${d.id}(${d.phase || 'phase-2'})`).join('、')}`);
  }
  if (Array.isArray(deferredPlatforms) && deferredPlatforms.length > 0) {
    deferredParts.push(`延后平台 ${deferredPlatforms.join('、')}`);
  }
  const deferredNote = deferredParts.length > 0 ? `；分期延后：${deferredParts.join('，')}` : '';
  const replayNote = cleanReplayVerified ? '，干净副本复跑通过' : '';
  const line2 = `实测与证据：真实通过用例 ${passedTestsCount} 项（0 跳过 / 0 待办）${replayNote}，构建指纹 ${(manifestSha256 || '').slice(0, 12)}${unverifiedNote}${deferredNote}，证据：${evidencePath}。`;
  const lines = [line1, line2];
  if (Array.isArray(pendingDecisions) && pendingDecisions.length > 0) {
    lines.push(`待您决定：${pendingDecisions.join('；')}。`);
  }
  return lines;
}

function stripCommentsAndTestTitles(sourceCode) {
  const withoutBlock = String(sourceCode || '').replace(/\/\*[\s\S]*?\*\//g, '');
  const withoutLine = withoutBlock.replace(/(^|[^:\\])\/\/.*$/gm, '$1');
  return withoutLine.replace(
    /(\b(?:test|it|describe)(?:\.(?:only|skip|todo|concurrent))?\s*\(\s*)(['"`])(?:\\.|(?!\2)[\s\S])*?\2(\s*,)/g,
    '$1"__STRIPPED_TITLE__"$3',
  );
}

function unescapeSimpleJsWhitespace(raw) {
  return String(raw || '')
    .replace(/\\[trnfbv0]/g, ' ')
    .replace(/\\u00(?:09|0[aAdD]|20)|\\u3000|\\u[fF][eE][fF][fF]/g, ' ')
    .replace(/\\s/g, ' ');
}

function hasBlankStringSample(expr) {
  const text = String(expr || '');
  for (const tok of text.matchAll(/(['"`])((?:\\.|(?!\1)[\s\S])*)\1/g)) {
    const val = tok[2];
    if (val === '__STRIPPED_TITLE__') continue;
    if (unescapeSimpleJsWhitespace(val).trim().length === 0) return true;
  }
  return false;
}

function extractBalancedBrackets(code, openChar, closeChar) {
  const spans = [];
  const s = String(code || '');
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      const q = ch;
      i++;
      while (i < s.length) {
        if (s[i] === '\\') {
          i += 2;
          continue;
        }
        if (s[i] === q) break;
        i++;
      }
      continue;
    }
    if (ch === openChar) {
      let depth = 1;
      let j = i + 1;
      let quote = '';
      while (j < s.length && depth > 0) {
        const c = s[j];
        if (quote) {
          if (c === '\\') {
            j += 2;
            continue;
          }
          if (c === quote) quote = '';
          j++;
          continue;
        }
        if (c === '"' || c === "'" || c === '`') {
          quote = c;
          j++;
          continue;
        }
        if (c === openChar) depth++;
        else if (c === closeChar) depth--;
        j++;
      }
      if (depth === 0) {
        spans.push(s.slice(i + 1, j - 1));
      }
    }
  }
  return spans;
}

function hasDuplicateLiteralInArrayOrObjectList(executableCode) {
  const arrays = extractBalancedBrackets(executableCode, '[', ']');
  for (const inner of arrays) {
    if (inner.trim().length < 2) continue;
    const topElems = splitTopLevelArgs(inner);
    const seenStr = new Set();
    const seenNum = new Set();
    const seenProp = new Set();
    for (const elem of topElems) {
      const trimmed = elem.trim();
      const strMatch = trimmed.match(/^(['"`])((?:\\.|(?!\1)[\s\S])*)\1$/);
      if (strMatch) {
        const rawVal = strMatch[2];
        if (rawVal === '__STRIPPED_TITLE__') continue;
        const norm = unescapeSimpleJsWhitespace(rawVal).trim().toLowerCase();
        if (!norm) continue;
        if (seenStr.has(norm)) return true;
        seenStr.add(norm);
        continue;
      }
      if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) {
        if (seenNum.has(trimmed)) return true;
        seenNum.add(trimmed);
        continue;
      }
      for (const propMatch of trimmed.matchAll(/\b(?:id|invId|url|title|key|code|slug|tag|name)\s*:\s*(['"`])((?:\\.|(?!\1).)+)\1/g)) {
        const keyName = propMatch[0].split(':')[0].trim();
        const keyVal = unescapeSimpleJsWhitespace(propMatch[2]).trim().toLowerCase();
        if (!keyVal) continue;
        const pair = `${keyName}:${keyVal}`;
        if (seenProp.has(pair)) return true;
        seenProp.add(pair);
      }
    }
  }
  return false;
}

function hasPostCallInputImmutabilityAssertion(executableCode) {
  if (/Object\.freeze\s*\(/i.test(executableCode)) {
    const freezePassedOrAsserted =
      /[A-Za-z_$][\w$]*\s*\([^)]*Object\.freeze\s*\(/.test(executableCode) ||
      /\bassert\b|\bexpect\s*\(/.test(executableCode);
    if (freezePassedOrAsserted) return true;
  }
  if (/structuredClone\s*\(/i.test(executableCode)) {
    if (/\bassert\.(?:deepEqual|deepStrictEqual|equal|strictEqual)\s*\(|\bexpect\s*\(/.test(executableCode)) {
      return true;
    }
  }
  if (/createHash\s*\(\s*['"]sha256['"]\s*\)[\s\S]{0,400}readFileSync/i.test(executableCode)) return true;
  for (const decl of executableCode.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\[/g)) {
    const varName = decl[1];
    const afterDecl = executableCode.slice(decl.index + decl[0].length);
    const passedToCall =
      new RegExp(`(?<!assert\\.)\\b(?!assert\\b|expect\\b)[A-Za-z_$][\\w$]*\\s*\\([^)]*\\b${escapeRegExp(varName)}\\b`).exec(afterDecl) ||
      /(?<!assert\.)\b(?!assert\b|expect\b)[A-Za-z_$][\w$]*\s*\(\s*\)/.exec(afterDecl);
    if (!passedToCall) continue;
    const afterCall = afterDecl.slice(passedToCall.index + passedToCall[0].length);
    const assertedAfter = new RegExp(
      `\\bassert\\.(?:deepEqual|deepStrictEqual|equal|strictEqual)\\s*\\(\\s*${escapeRegExp(varName)}\\b|\\bexpect\\s*\\(\\s*${escapeRegExp(varName)}\\b`,
    ).test(afterCall);
    if (assertedAfter) return true;
  }
  return false;
}

function arrayLiteralContainsBlankString(expr) {
  for (const inner of extractBalancedBrackets(expr, '[', ']')) {
    for (const elem of splitTopLevelArgs(inner)) {
      const m = elem.trim().match(/^(['"`])((?:\\.|(?!\1)[\s\S])*)\1$/);
      if (!m) continue;
      if (m[2] === '__STRIPPED_TITLE__') continue;
      if (unescapeSimpleJsWhitespace(m[2]).trim().length === 0) return true;
    }
  }
  return false;
}

function isStructuralOrTypeOnlyTarget(expr) {
  const s = String(expr || '').trim();
  if (!s) return true;
  if (/^(?:Array\.isArray|Boolean)\s*\(/.test(s)) return true;
  if (/\bArray\.isArray\s*\(|\btypeof\b|\binstanceof\b/.test(s)) return true;
  if (/\.(?:length|size)\b|\bObject\.(?:keys|values|entries)\s*\([^)]*\)\.length\b/.test(s)) return true;
  if (/^[!]+/.test(s)) return true;
  return false;
}

function isConcreteExpectedValueExpr(method, firstArg, secondArg) {
  if (isStructuralOrTypeOnlyTarget(firstArg)) return false;
  if (method === 'ok') {
    const cmp = firstArg.match(/^(.+?)\s*(===|==)\s*(.+)$/);
    if (!cmp) return false;
    const lhs = cmp[1].trim();
    const rhs = cmp[3].trim();
    if (isStructuralOrTypeOnlyTarget(lhs) || isStructuralOrTypeOnlyTarget(rhs)) return false;
    if (/^(?:undefined|null|true|false)$/.test(rhs) && !/\.(?:ok|valid|passed|active)\b/.test(lhs)) return false;
    return rhs.length > 0;
  }
  const cleanSecond = String(secondArg || '').trim();
  if (!cleanSecond || cleanSecond === 'undefined' || cleanSecond === 'null') return false;
  return true;
}

function splitTopLevelArgs(inner) {
  const args = [];
  let depth = 0;
  let quote = '';
  let start = 0;
  const s = String(inner || '');
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    else if (ch === ',' && depth === 0) {
      args.push(s.slice(start, i).trim());
      start = i + 1;
    }
  }
  const tail = s.slice(start).trim();
  if (tail) args.push(tail);
  return args;
}

function extractTopLevelTwoArgs(inner) {
  let depth = 0;
  let quote = '';
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    else if (ch === ',' && depth === 0) {
      return [inner.slice(0, i).trim(), inner.slice(i + 1).trim()];
    }
  }
  return [inner.trim(), ''];
}

function findMatchingCloseParen(code, openParenIdx) {
  let depth = 0;
  let quote = '';
  for (let i = openParenIdx; i < code.length; i++) {
    const ch = code[i];
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function extractBalancedStatementRhs(code, startIdx) {
  let depth = 0;
  let quote = '';
  let i = startIdx;
  while (i < code.length && /\s/.test(code[i])) i++;
  const begin = i;
  for (; i < code.length; i++) {
    const ch = code[i];
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') {
      if (depth === 0) break;
      depth--;
    } else if (depth === 0 && (ch === ';' || ch === '\n')) {
      if (ch === '\n') {
        const prev = code.slice(begin, i).trimEnd();
        if (/[=+\-*/?:.,|&]$/.test(prev)) continue;
      }
      break;
    }
  }
  return { rhs: code.slice(begin, i).trim(), endIdx: i };
}

function stripCommentsPreserveStrings(code) {
  return scanJsLexical(code, false);
}

function extractTestCaseScopes(executableCode, rawCode = '') {
  const scopes = [];
  const caseNames = [];
  const maskedRanges = [];
  const rawNames = [];
  if (rawCode) {
    const uncommentedRaw = stripCommentsPreserveStrings(rawCode);
    const rawRe = /\b(?:test|it)\s*\(\s*(['"`])((?:\\.|(?!\1)[\s\S])*?)\1/g;
    let rm;
    while ((rm = rawRe.exec(uncommentedRaw)) !== null) {
      rawNames.push(rm[2]);
    }
  }
  const re = /\b(?:test|it)\s*\(/g;
  let m;
  let idx = 0;
  while ((m = re.exec(executableCode)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    const closeIdx = findMatchingCloseParen(executableCode, openIdx);
    if (closeIdx < 0) continue;
    scopes.push(executableCode.slice(openIdx + 1, closeIdx));
    caseNames.push(rawNames[idx] || `case_${idx + 1}`);
    maskedRanges.push([m.index, closeIdx + 1]);
    re.lastIndex = closeIdx + 1;
    idx++;
  }
  if (scopes.length === 0) {
    return { topScope: '', caseScopes: [executableCode], caseNames: ['default'] };
  }
  let topScope = '';
  let cursor = 0;
  for (const [s, e] of maskedRanges) {
    topScope += executableCode.slice(cursor, s) + '\n';
    cursor = e;
  }
  topScope += executableCode.slice(cursor);
  return { topScope, caseScopes: scopes, caseNames };
}

function tryReadReferencedFixtureContent(rhs, rootDir) {
  if (!rootDir || !/\.(?:json|txt|csv|tsv|md|jsonl)\b/i.test(rhs)) return '';
  const lits = [...String(rhs).matchAll(/(['"`])((?:\\.|(?!\1)[^'"`])+)\1/g)].map((m) => m[2]).filter((s) => s !== '__STRIPPED_TITLE__');
  if (lits.length === 0) return '';
  const candidates = [lits.join('/'), lits[lits.length - 1]];
  for (const relCand of candidates) {
    const cleanRel = relCand.replace(/^\.+[\\/]/, '');
    const full = join(rootDir, cleanRel);
    if (existsSync(full)) {
      try {
        const st = statSync(full);
        if (st.isFile() && st.size > 0 && st.size <= 65536) {
          return readFileSync(full, 'utf8');
        }
      } catch {}
    }
  }
  return '';
}

function expandExpressionWithDataVars(expr, dataVars, depth = 0) {
  const s = String(expr || '').trim();
  if (!s || depth > 3) return s;
  if (dataVars.has(s)) {
    return expandExpressionWithDataVars(dataVars.get(s), dataVars, depth + 1);
  }
  return s.replace(/\b([A-Za-z_$][\w$]*)\b/g, (id) => {
    if (dataVars.has(id) && dataVars.get(id) !== s) {
      return expandExpressionWithDataVars(dataVars.get(id), dataVars, depth + 1);
    }
    return id;
  });
}

const NON_BUSINESS_HELPER_CALL_RE =
  /^(?:require|mkdtempSync|mkdirSync|fsMkdir|join|resolve|dirname|basename|relative|createHash|existsSync|statSync|lstatSync|Date\.now|String|Number|Boolean|Array\.from|Array\.isArray|Object\.keys|Object\.values|Object\.entries|Set|Map)\s*\(/;

function collectScopeBindings(scopeCode, baseDataVars, baseFileContents, rootDir) {
  const dataVars = new Map(baseDataVars);
  const fileContents = new Map(baseFileContents);
  const outputFileLineage = new Map();
  const callVars = new Map();
  const calleeCounts = new Map();

  const declRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/g;
  let dm;
  while ((dm = declRe.exec(scopeCode)) !== null) {
    const varName = dm[1];
    const { rhs, endIdx } = extractBalancedStatementRhs(scopeCode, dm.index + dm[0].length);
    declRe.lastIndex = Math.max(dm.index + dm[0].length, endIdx);
    if (!rhs) continue;

    const fixtureText = tryReadReferencedFixtureContent(rhs, rootDir);
    if (fixtureText) {
      fileContents.set(varName, fixtureText);
    }

    if (/^(?:\[|\{|['"`]|-?\d|(?:Object\.freeze|structuredClone)\s*\()/.test(rhs)) {
      dataVars.set(varName, expandExpressionWithDataVars(rhs, dataVars));
      continue;
    }

    const subMatch = rhs.match(/\b(?:spawnSync|execFileSync)\s*\(/);
    if (subMatch) {
      const openIdx = rhs.indexOf('(', subMatch.index);
      const closeIdx = findMatchingCloseParen(rhs, openIdx);
      const subInner = closeIdx > openIdx ? rhs.slice(openIdx + 1, closeIdx) : rhs;
      const subArgs = splitTopLevelArgs(subInner);
      const argvExpr = subArgs[1] || subInner;
      const tokens = argvExpr.startsWith('[') ? splitTopLevelArgs(argvExpr.slice(1, -1)) : [argvExpr];
      const matchedInputs = [];
      let lastPathIdent = '';
      for (const tok of tokens) {
        const cleanTok = tok.trim();
        const expandedTok = expandExpressionWithDataVars(cleanTok, dataVars);
        if (fileContents.has(cleanTok)) {
          matchedInputs.push(fileContents.get(cleanTok));
        } else if (dataVars.has(cleanTok)) {
          matchedInputs.push(dataVars.get(cleanTok));
        } else {
          const inlineFix = tryReadReferencedFixtureContent(cleanTok, rootDir);
          if (inlineFix) {
            matchedInputs.push(inlineFix);
          } else if (/\bJSON\.stringify\s*\(|\[|\{/.test(expandedTok)) {
            matchedInputs.push(expandedTok);
          }
        }
        if (/^[A-Za-z_$][\w$]*$/.test(cleanTok)) lastPathIdent = cleanTok;
      }
      const boundInput = matchedInputs.join('\n');
      const nextCnt = (calleeCounts.get('__subprocess__') || 0) + 1;
      calleeCounts.set('__subprocess__', nextCnt);
      callVars.set(varName, { callee: '__subprocess__', boundInput, isSubprocess: true, callCount: nextCnt });
      if (lastPathIdent && !fileContents.has(lastPathIdent)) {
        outputFileLineage.set(lastPathIdent, boundInput);
      }
      continue;
    }

    const readOutMatch = rhs.match(/\breadFileSync\s*\(\s*([A-Za-z_$][\w$]*)\b/);
    if (readOutMatch && outputFileLineage.has(readOutMatch[1])) {
      callVars.set(varName, {
        callee: '__subprocess_file__',
        boundInput: outputFileLineage.get(readOutMatch[1]),
        isSubprocess: true,
        callCount: calleeCounts.get('__subprocess__') || 1,
      });
      continue;
    }

    const stdoutRefMatch = rhs.match(/\b([A-Za-z_$][\w$]*)\.stdout\b/);
    if (stdoutRefMatch && callVars.has(stdoutRefMatch[1])) {
      callVars.set(varName, { ...callVars.get(stdoutRefMatch[1]) });
      continue;
    }

    const fnCallMatch = rhs.match(/^(?:await\s+)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*\(/);
    if (fnCallMatch && !NON_BUSINESS_HELPER_CALL_RE.test(rhs.replace(/^await\s+/, ''))) {
      const callee = fnCallMatch[1];
      const openIdx = rhs.indexOf('(');
      const closeIdx = findMatchingCloseParen(rhs, openIdx);
      const argInner = closeIdx > openIdx ? rhs.slice(openIdx + 1, closeIdx) : '';
      const rawArgs = splitTopLevelArgs(argInner);
      const resolvedArgs = rawArgs.map((a) => expandExpressionWithDataVars(a, dataVars));
      const nextCnt = (calleeCounts.get(callee) || 0) + 1;
      calleeCounts.set(callee, nextCnt);
      callVars.set(varName, {
        callee,
        boundInput: resolvedArgs.join('\n'),
        isSubprocess: false,
        callCount: nextCnt,
      });
    }

    const writeInlineRe = /\bwriteFileSync\s*\(/g;
    let wm;
    while ((wm = writeInlineRe.exec(scopeCode)) !== null) {
      const wOpen = wm.index + wm[0].length - 1;
      const wClose = findMatchingCloseParen(scopeCode, wOpen);
      if (wClose < 0) continue;
      const wArgs = splitTopLevelArgs(scopeCode.slice(wOpen + 1, wClose));
      if (wArgs.length >= 2) {
        const targetKey = wArgs[0].trim();
        fileContents.set(targetKey, expandExpressionWithDataVars(wArgs[1], dataVars));
      }
      writeInlineRe.lastIndex = wClose + 1;
    }
  }

  let hasWriteSync = false;
  const writeRe2 = /\bwriteFileSync\s*\(/g;
  let wm2;
  while ((wm2 = writeRe2.exec(scopeCode)) !== null) {
    const wOpen = wm2.index + wm2[0].length - 1;
    const wClose = findMatchingCloseParen(scopeCode, wOpen);
    if (wClose < 0) continue;
    const wArgs = splitTopLevelArgs(scopeCode.slice(wOpen + 1, wClose));
    if (wArgs.length >= 2) {
      fileContents.set(wArgs[0].trim(), expandExpressionWithDataVars(wArgs[1], dataVars));
      hasWriteSync = true;
    }
    writeRe2.lastIndex = wClose + 1;
  }
  if (hasWriteSync) {
    const subDeclRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:spawnSync|execFileSync)\s*\(/g;
    let sm;
    while ((sm = subDeclRe.exec(scopeCode)) !== null) {
      const runName = sm[1];
      const openIdx = scopeCode.indexOf('(', sm.index + sm[0].length - 1);
      const closeIdx = findMatchingCloseParen(scopeCode, openIdx);
      if (closeIdx < 0) continue;
      const subArgs = splitTopLevelArgs(scopeCode.slice(openIdx + 1, closeIdx));
      const argvExpr = subArgs[1] || '';
      const tokens = argvExpr.startsWith('[') ? splitTopLevelArgs(argvExpr.slice(1, -1)) : [argvExpr];
      const matchedInputs = [];
      let lastPathIdent = '';
      for (const tok of tokens) {
        const cleanTok = tok.trim();
        const expandedTok = expandExpressionWithDataVars(cleanTok, dataVars);
        if (fileContents.has(cleanTok)) matchedInputs.push(fileContents.get(cleanTok));
        else if (dataVars.has(cleanTok)) matchedInputs.push(dataVars.get(cleanTok));
        else if (/\bJSON\.stringify\s*\(|\[|\{/.test(expandedTok)) matchedInputs.push(expandedTok);
        if (/^[A-Za-z_$][\w$]*$/.test(cleanTok)) lastPathIdent = cleanTok;
      }
      if (matchedInputs.length > 0) {
        const boundInput = matchedInputs.join('\n');
        const prev = callVars.get(runName);
        callVars.set(runName, {
          callee: '__subprocess__',
          boundInput,
          isSubprocess: true,
          callCount: prev?.callCount || 1,
        });
        if (lastPathIdent && !fileContents.has(lastPathIdent)) {
          outputFileLineage.set(lastPathIdent, boundInput);
        }
      }
    }
    for (const [k, v] of callVars.entries()) {
      if (v.callee === '__subprocess_file__' || !v.boundInput) {
        const reRead = new RegExp(`\\b${escapeRegExp(k)}\\s*=\\s*[^;\\n]*?readFileSync\\s*\\(\\s*([A-Za-z_$][\\w$]*)\\b`).exec(scopeCode);
        if (reRead && outputFileLineage.has(reRead[1])) {
          v.boundInput = outputFileLineage.get(reRead[1]);
        }
        const reOut = new RegExp(`\\b${escapeRegExp(k)}\\s*=\\s*[^;\\n]*?\\b([A-Za-z_$][\\w$]*)\\.stdout\\b`).exec(scopeCode);
        if (reOut && callVars.get(reOut[1])?.boundInput) {
          v.boundInput = callVars.get(reOut[1]).boundInput;
        }
      }
    }
  }

  return { dataVars, fileContents, outputFileLineage, callVars, calleeCounts };
}

function tryParseJsLiteralExpr(expr) {
  const s = String(expr || '').trim();
  if (!s || s.length > 1500) return { ok: false };
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return { ok: true, value: Number(s) };
  if (s === 'true') return { ok: true, value: true };
  if (s === 'false') return { ok: true, value: false };
  if (s === 'null') return { ok: true, value: null };
  const strM = s.match(/^(['"])((?:\\.|(?!\1)[^'"\r\n])*)\1$/);
  if (strM) return { ok: true, value: unescapeSimpleJsWhitespace(strM[2]) };
  if ((s.startsWith('[') && s.endsWith(']')) || (s.startsWith('{') && s.endsWith('}'))) {
    try {
      const jsonLike = s
        .replace(/'([^'\\]*(?:\\.[^'\\]*)*)'/g, (_, g1) => JSON.stringify(g1))
        .replace(/([{,]\s*)([A-Za-z_$][\w$]*)\s*:/g, '$1"$2":');
      return { ok: true, value: JSON.parse(jsonLike) };
    } catch {}
  }
  return { ok: false };
}

function resolveAssertionSameCallLineage(firstArg, scopeBindings) {
  const s = String(firstArg || '').trim();
  const { dataVars, outputFileLineage, callVars, calleeCounts } = scopeBindings;

  const readFileInline = s.match(/\breadFileSync\s*\(\s*([A-Za-z_$][\w$]*)\b/);
  if (readFileInline && outputFileLineage.has(readFileInline[1])) {
    return {
      callsFnInline: true,
      refsOutputVar: false,
      callee: '__subprocess_file__',
      rawArgExprs: [],
      boundInput: outputFileLineage.get(readFileInline[1]),
      isSubprocess: true,
      sameCalleeCallCount: calleeCounts.get('__subprocess__') || 1,
    };
  }
  const stdoutInline = s.match(/\b([A-Za-z_$][\w$]*)\.stdout\b/);
  if (stdoutInline && callVars.has(stdoutInline[1])) {
    const info = callVars.get(stdoutInline[1]);
    return {
      callsFnInline: true,
      refsOutputVar: true,
      callee: info.callee || '__subprocess__',
      rawArgExprs: [],
      boundInput: info.boundInput,
      isSubprocess: true,
      sameCalleeCallCount: info.callCount || 1,
    };
  }

  const inlineCallMatch = /\b(?!assert\b|expect\b|async\b|existsSync\b|Array\b|Object\b|Boolean\b|Number\b|String\b|JSON\b|readFileSync\b)([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*\(/.exec(s);
  if (inlineCallMatch && !/^existsSync\s*\(\s*['"]\.audit\//.test(s)) {
    const callee = inlineCallMatch[1];
    const openIdx = s.indexOf('(', inlineCallMatch.index);
    const closeIdx = findMatchingCloseParen(s, openIdx);
    const argInner = closeIdx > openIdx ? s.slice(openIdx + 1, closeIdx) : '';
    const rawArgs = splitTopLevelArgs(argInner);
    const expandedArgs = rawArgs.map((a) => expandExpressionWithDataVars(a, dataVars));
    const boundInput = expandedArgs.join('\n');
    return {
      callsFnInline: true,
      refsOutputVar: false,
      callee,
      rawArgExprs: expandedArgs,
      boundInput,
      isSubprocess: false,
      sameCalleeCallCount: (calleeCounts.get(callee) || 0) + 1,
    };
  }

  const rootVarMatch = s.match(/^([A-Za-z_$][\w$]*)\b/);
  if (rootVarMatch && callVars.has(rootVarMatch[1])) {
    const info = callVars.get(rootVarMatch[1]);
    return {
      callsFnInline: false,
      refsOutputVar: true,
      callee: info.callee || '',
      rawArgExprs: info.boundInput ? info.boundInput.split('\n') : [],
      boundInput: info.boundInput,
      isSubprocess: Boolean(info.isSubprocess),
      sameCalleeCallCount: info.callCount || 1,
    };
  }

  for (const [v, info] of callVars.entries()) {
    if (new RegExp(`\\b${v}\\b`).test(s)) {
      return {
        callsFnInline: false,
        refsOutputVar: true,
        callee: info.callee || '',
        rawArgExprs: info.boundInput ? info.boundInput.split('\n') : [],
        boundInput: info.boundInput,
        isSubprocess: Boolean(info.isSubprocess),
        sameCalleeCallCount: info.callCount || 1,
      };
    }
  }

  return {
    callsFnInline: false,
    refsOutputVar: false,
    callee: '',
    rawArgExprs: [],
    boundInput: '',
    isSubprocess: false,
    sameCalleeCallCount: 0,
  };
}

function extractOutputAssertionFacts(executableCode, rootDir = '', rawCode = '') {
  const { topScope, caseScopes, caseNames } = extractTestCaseScopes(executableCode, rawCode);
  const topBindings = collectScopeBindings(topScope, new Map(), new Map(), rootDir);
  const outputAssertions = [];
  const caseCallsMap = [];

  for (let ci = 0; ci < caseScopes.length; ci++) {
    const scopeCode = caseScopes[ci];
    const caseName = caseNames[ci] || `case_${ci + 1}`;
    const scopeBindings = collectScopeBindings(scopeCode, topBindings.dataVars, topBindings.fileContents, rootDir);
    const { dataVars, callVars } = scopeBindings;
    const caseFacts = [];

    const assertHeadRe = /\bassert\.(deepEqual|deepStrictEqual|equal|strictEqual|ok|match|doesNotMatch|throws|rejects)\s*\(/g;
    for (const m of scopeCode.matchAll(assertHeadRe)) {
      const method = m[1];
      const openIdx = m.index + m[0].length - 1;
      const closeIdx = findMatchingCloseParen(scopeCode, openIdx);
      if (closeIdx < 0) continue;
      const inner = scopeCode.slice(openIdx + 1, closeIdx);
      const [firstArg, restArgs] = extractTopLevelTwoArgs(inner);
      const [secondArg] = restArgs ? extractTopLevelTwoArgs(restArgs) : [''];
      if (method === 'throws' || method === 'rejects') {
        const lineage = resolveAssertionSameCallLineage(firstArg, scopeBindings);
        const parsedArgs = (lineage.rawArgExprs || []).map((x) => tryParseJsLiteralExpr(x)).filter((x) => x.ok).map((x) => x.value);
        const fact = {
          caseName,
          method,
          firstArg,
          secondArg,
          ...lineage,
          parsedArgs,
          parsedExpected: { ok: false },
          isDirectConstIdentifier: false,
          isConcreteValueAssertion: false,
          isNegativeGuardAssertion: true,
        };
        outputAssertions.push(fact);
        caseFacts.push(fact);
        continue;
      }
      if (dataVars.has(firstArg) && !callVars.has(firstArg)) {
        continue;
      }
      const lineage = resolveAssertionSameCallLineage(firstArg, scopeBindings);
      const isDirectConstIdentifier =
        /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?$/.test(firstArg) &&
        !dataVars.has(firstArg) &&
        firstArg !== 'fail';
      if (lineage.callsFnInline || lineage.refsOutputVar || isDirectConstIdentifier) {
        const parsedArgs = (lineage.rawArgExprs || []).map((x) => tryParseJsLiteralExpr(x)).filter((x) => x.ok).map((x) => x.value);
        const fact = {
          caseName,
          method,
          firstArg,
          secondArg,
          ...lineage,
          parsedArgs,
          parsedExpected: tryParseJsLiteralExpr(secondArg),
          isDirectConstIdentifier,
          isConcreteValueAssertion: isConcreteExpectedValueExpr(method, firstArg, secondArg),
          isNegativeGuardAssertion: false,
        };
        outputAssertions.push(fact);
        caseFacts.push(fact);
      }
    }

    const expHeadRe = /\bexpect\s*\(/g;
    let em;
    while ((em = expHeadRe.exec(scopeCode)) !== null) {
      const openIdx = em.index + em[0].length - 1;
      const closeIdx = findMatchingCloseParen(scopeCode, openIdx);
      if (closeIdx < 0) continue;
      const firstArg = scopeCode.slice(openIdx + 1, closeIdx).trim();
      const after = scopeCode.slice(closeIdx + 1);
      const matcherM = after.match(/^\s*\.\s*(toEqual|toStrictEqual|toBe|toThrow|rejects\.toThrow)\s*\(/);
      if (!matcherM) continue;
      const mOpen = closeIdx + 1 + matcherM[0].length - 1;
      const mClose = findMatchingCloseParen(scopeCode, mOpen);
      if (mClose < 0) continue;
      const method = matcherM[1];
      const secondArg = scopeCode.slice(mOpen + 1, mClose).trim();
      const isThrowMatcher = method === 'toThrow' || method === 'rejects.toThrow';
      if (!isThrowMatcher && dataVars.has(firstArg) && !callVars.has(firstArg)) continue;
      const lineage = resolveAssertionSameCallLineage(firstArg, scopeBindings);
      const parsedArgs = (lineage.rawArgExprs || []).map((x) => tryParseJsLiteralExpr(x)).filter((x) => x.ok).map((x) => x.value);
      const fact = {
        caseName,
        method,
        firstArg,
        secondArg,
        ...lineage,
        parsedArgs,
        parsedExpected: tryParseJsLiteralExpr(secondArg),
        isDirectConstIdentifier: !lineage.callsFnInline,
        isConcreteValueAssertion: !isThrowMatcher && isConcreteExpectedValueExpr(method, firstArg, secondArg),
        isNegativeGuardAssertion: isThrowMatcher,
      };
      outputAssertions.push(fact);
      caseFacts.push(fact);
      expHeadRe.lastIndex = mClose + 1;
    }

    caseCallsMap.push({ caseName, facts: caseFacts });
  }

  return { outputAssertions, caseCallsMap };
}

function parseZhOrArabicNumber(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return Number(s);
  if (s === '半') return 0.5;
  const digitMap = { 零: 0, 〇: 0, 一: 1, 壹: 1, 二: 2, 两: 2, 兩: 2, 贰: 2, 三: 3, 四: 4, 五: 5, 六: 6, 七: 7, 八: 8, 九: 9 };
  if (s in digitMap) return digitMap[s];
  if (!/^[零〇一壹二两兩贰三四五六七八九十百千万]+$/.test(s)) return null;
  if (/^[一壹二两兩贰三四五六七八九]{2}$/.test(s)) {
    return digitMap[s[0]] * 10 + digitMap[s[1]];
  }
  let total = 0;
  let section = 0;
  let num = 0;
  const unitMap = { 十: 10, 百: 100, 千: 1000, 万: 10000 };
  for (const ch of s) {
    if (ch in digitMap) {
      num = digitMap[ch];
    } else if (ch in unitMap) {
      const u = unitMap[ch];
      if (u === 10000) {
        section = (section + num) * u;
        total += section;
        section = 0;
      } else {
        section += (num === 0 && u === 10 ? 1 : num) * u;
      }
      num = 0;
    }
  }
  return total + section + num;
}

const ZH_OR_NUM_TOKEN = '(?:\\d+(?:\\.\\d+)?|[零〇一二两三四五六七八九十百千万]+|半)';

function looksLikeAggregateHeaderText(req, contract = null) {
  if (!req || req.kind !== 'functional_goal') return false;
  const clause = String(req.clause || '').trim();
  if (!/^(?:修复|修改|改进|优化|调整|开发|实现|新增|创建|补齐|完善|重构|处理|编写)/.test(clause)) return false;
  if (/\d|[零一二两三四五六七八九十百千万半]|(?:每|首|超过|超出|不足|以下|以上|以内|满|减|折|免|最高|最低|封顶|保底|不超过|至少|最多|如果|若|当|报错|抛错|拒绝|禁止|不能|不得|过滤|去重|重复|原件|原数据|原文件|不改动|转为|转换|排序|格式)/i.test(clause)) {
    return false;
  }
  const eps = Array.isArray(contract?.declaredEntrypoints) ? contract.declaredEntrypoints : [];
  const outs = Array.isArray(contract?.declaredOutputTargets) ? contract.declaredOutputTargets : [];
  const stripped = stripDeclaredEntriesAndOutputs(clause, eps, outs);
  return stripped.length <= 40;
}

function isMetaDirectiveClause(clause) {
  const s = String(clause || '').trim();
  if (!s || /\d/.test(s)) return false;
  if (!/(?:修好|改好|修复完|验完|验证完|自测完|复测完|交给我|交付给我|告诉我|发给我|汇报|回报)/.test(s)) {
    return false;
  }
  return /^(?:修好|改好|做完|完成|处理完|搞定|验收完|修复完)?(?:后|完)?(?:彻底|全面|仔细|完整)?(?:验完|验证完|测试完|检查完|自测完|复测完)?(?:再|直接|然后)?(?:交给我|交付给我|交付|提交|回报|汇报|告诉我|发给我)[。！!.]*$/.test(s);
}

function isOutputSpecClause(clause, allReqs = []) {
  const s = String(clause || '').trim();
  if (!s || /\d/.test(s)) return false;
  if (/(?:满|低于|高于|超过|超出|未满|不满|不足|以上|以下|以内|如果|若|当|每|扣|减|折|加收|免费|全价|半价|vip|会员|普通|开始[前后]|开课[前后])/i.test(s)) {
    return false;
  }
  const m = /^(?:最终)?(?:返回|输出|计算并返回)(?:含([\u4e00-\u9fa5A-Za-z]{1,8})的)?(?:最终|实际|总)?(?:应付|实付|支付|结算|交易|订单|退款|收费)?(?:总额|总价|金额|费用|价格|结果|数值)[。！!.]*$/.exec(s);
  if (!m) return false;
  const includedItem = m[1] || '';
  if (includedItem) {
    const othersText = (Array.isArray(allReqs) ? allReqs : [])
      .filter((r) => String(r?.clause || '').trim() !== s)
      .map((r) => String(r?.clause || ''))
      .join(' ');
    if (!othersText || !othersText.includes(includedItem)) return false;
  }
  return true;
}

function isSummaryLikeClause(sem) {
  return Boolean(sem?.isAggregateGoal || sem?.isMetaDirective || sem?.isOutputSpec);
}

function isAggregateGoalClause(req, allReqs = [], contract = null) {
  if (!looksLikeAggregateHeaderText(req, contract)) return false;
  const list = Array.isArray(allReqs) ? allReqs : [];
  if (list.length < 2 || list[0]?.id !== req.id) return false;
  return list.slice(1).some((r) => !looksLikeAggregateHeaderText(r, contract) && !isMetaDirectiveClause(r.clause) && !isOutputSpecClause(r.clause, list));
}

function extractPrivilegedTag(s) {
  const m = /(vip|svip|会员|plus|pro|尊享|贵宾|老用户|老客|新用户|新客|学生|老人|长者|员工|加急|周末|节假日|夜间|偏远)/i.exec(s);
  if (!m) return null;
  const t = m[1].toLowerCase();
  if (/^(?:vip|svip|会员|plus|pro|尊享|贵宾)$/.test(t)) return 'member';
  if (/^(?:老用户|老客)$/.test(t)) return 'loyal';
  if (/^(?:新用户|新客)$/.test(t)) return 'new_user';
  if (/^(?:老人|长者)$/.test(t)) return 'senior';
  if (/^(?:周末|节假日)$/.test(t)) return 'holiday';
  return t;
}

function extractClauseMetricRangeAndOutcome(bodyClause) {
  const s = String(bodyClause || '').trim();
  const isNormalSubject = /(?:普通用户|非\s*(?:会员|vip|svip|偏远|学生|老人|长者|夜间|加急|周末|节假日|新客|老客|内部|员工)|普通会员|普通订单|普通客户|常规用户|标准用户|工作日|普通人)/i.test(s);
  const isPrivilegedSubject =
    !isNormalSubject &&
    /(?:vip|svip|会员|plus|pro|尊享|贵宾|老用户|老客|新用户|新客|学生|老人|长者|员工|加急|周末|节假日|夜间|偏远)/i.test(s);
  const subjectRole = isPrivilegedSubject ? 'privileged' : isNormalSubject ? 'normal' : 'any';
  const privilegedTag = isPrivilegedSubject ? extractPrivilegedTag(s) : null;

  const eventPhase = /(?:开[始课启]|生效|截止|过期|超时|发车|起飞|入住|检票|开演|到期)后/.test(s)
    ? 'after'
    : /(?:开[始课启]|生效|截止|过期|超时|发车|起飞|入住|检票|开演|到期)前/.test(s)
      ? 'before'
      : null;

  const unconditionalMetric = /(?:无论|不管|不论|不限|任意|任何|一律|统统)(?:金额|数量|时间|时长|里程|重量|距离|消费|多少|大小|高低|如何)?(?:多少)?(?:都|均|一律|全)?/.test(s);
  const isFallbackClause = /^(?:其余|其他|其它|否则|除此之外|余下|默认)/.test(s);

  const unitHint = /(?:岁|年龄|周岁|age\b)/i.test(s)
    ? 'age'
    : /(?:小时|分钟|秒|天|日|月|周|开[始课启]|生效|截止|过期|超时|发车|起飞|入住|hour|min|day|time)/i.test(s)
      ? 'time'
      : /(?:公斤|千克|克|斤|重量|weight|kg\b)/i.test(s)
        ? 'weight'
        : /(?:公里|千米|米|里程|距离|km\b|dist)/i.test(s)
          ? 'distance'
          : /(?:元|块|金额|订单|消费|商品|票价|原价|price|amount|subtotal)/i.test(s)
            ? 'money'
            : null;

  const hasConditionalPricingAction =
    /(?:加收|另收|额外收取|立减|减免|优惠\s*[\d一二两三四五六七八九十]|打\s*[\d一二两三四五六七八九十.]+\s*折|半价|全价|原价|免费|免运费|免配送费|免邮|免收|包邮|扣(?:除|取|减)?\s*[\d一二两三四五六七八九十.]+\s*[%％])/.test(s);
  const isOutputCapOrFloor =
    /(?:最高|封顶|上限|最多|最低|保底|下限)/.test(s) ||
    (!hasConditionalPricingAction &&
      /(?:优惠|减免|立减|抵扣|折扣|费用|收费|价格|总价|单次|全天)[^，,。；;]{0,6}(?:不超过|不得超过|不能超过|不高于|不低于|不得低于|不少于)/.test(s));
  const isRoundOnly = new RegExp(`(?:不足|不满|不到|未满|少于)\\s*(${ZH_OR_NUM_TOKEN})\\s*[\\u4e00-\\u9fa5A-Za-z]{0,4}?[^，,。；;]{0,8}?(?:按|算作|计作|计为|视为|进位为|取整为)`).test(s);
  const isPerUnitRate = /(?:每\s*[\d一二两三四五六七八九十半.]{0,4}\s*(?:小时|分钟|秒|天|日|月|周|公里|千米|米|公斤|千克|克|斤|吨|件|个|人|位|张|次|度|升|立方|平方|gb|mb|kb|hour|min|day|km|kg|item)[^，,。；;]{0,6}?(?:加收|加|增收|收费|收|计费|加价|按|为))/i.test(s);
  const isPerStepExcess = new RegExp(`(?<!(?:不得|不能|不|未))(?:超出|超过|高于|大于|续|额外)[^，,。；;]{0,14}?每(?!(?:单|笔))`).test(s);

  let min = null;
  let minInclusive = false;
  let max = null;
  let maxInclusive = false;
  let softInclusiveUpper = false;
  let hasExplicitRange = false;

  if (!isOutputCapOrFloor && !isRoundOnly && !isPerStepExcess) {
    const betweenRe = new RegExp(`(${ZH_OR_NUM_TOKEN})\\s*[\\u4e00-\\u9fa5A-Za-z]{0,3}?\\s*(?:至|到|~|-)\\s*(${ZH_OR_NUM_TOKEN})\\s*[\\u4e00-\\u9fa5A-Za-z]{0,3}`);
    const betweenM = betweenRe.exec(s);
    if (betweenM) {
      const lo = parseZhOrArabicNumber(betweenM[1]);
      const hi = parseZhOrArabicNumber(betweenM[2]);
      if (lo !== null && hi !== null && hi > lo) {
        const tailSnippet = s.slice(betweenM.index, betweenM.index + betweenM[0].length + 6);
        const explicitIncludeUpper = /(?:含|包括|及以上|及以下)/.test(tailSnippet);
        const explicitExcludeUpper = /(?:不含|未满|不满|以下不含)/.test(tailSnippet);
        min = lo;
        minInclusive = true;
        max = hi;
        maxInclusive = !explicitExcludeUpper;
        softInclusiveUpper = !explicitIncludeUpper && !explicitExcludeUpper;
        hasExplicitRange = true;
      }
    }

    if (!hasExplicitRange) {
      const lowerPreRe = new RegExp(`(?<!(?:不得|不能|不要|不可|不|未))(大于等于|不小于|不低于|不少于|>=|届满|满|达到|超过|超出|大于|高于|>)\\s*(${ZH_OR_NUM_TOKEN})`);
      const lowerPostRe = new RegExp(`(${ZH_OR_NUM_TOKEN})\\s*[\\u4e00-\\u9fa5A-Za-z]{0,4}?\\s*(及以上|以上|之外|以外)`);
      const lm = lowerPreRe.exec(s);
      const lpm = !lm ? lowerPostRe.exec(s) : null;
      if (lm) {
        const val = parseZhOrArabicNumber(lm[2]);
        if (val !== null && val >= 0) {
          min = val;
          minInclusive = /^(?:大于等于|不小于|不低于|不少于|>=|届满|满|达到)$/.test(lm[1]);
          hasExplicitRange = true;
        }
      } else if (lpm) {
        const val = parseZhOrArabicNumber(lpm[1]);
        if (val !== null && val >= 0) {
          min = val;
          minInclusive = /^(?:及以上|以上)$/.test(lpm[2]);
          hasExplicitRange = true;
        }
      }

      const upperPreRe = new RegExp(`(?<!(?:不得|不能|不要|不可|不|未))(小于等于|不大于|不高于|不超过|不超出|<=|未满|不满|小于|低于|不足|不到|<)\\s*(${ZH_OR_NUM_TOKEN})`);
      const upperPostRe = new RegExp(`(${ZH_OR_NUM_TOKEN})\\s*[\\u4e00-\\u9fa5A-Za-z]{0,4}?\\s*(及以下|以内|以下|之内|(?<![国省市区县院校园店厂部])内(?![容部存核]))`);
      const um = upperPreRe.exec(s);
      const upm = !um ? upperPostRe.exec(s) : null;
      if (um) {
        const val = parseZhOrArabicNumber(um[2]);
        if (val !== null && val > 0 && (min === null || Math.abs(val - min) > 1e-9)) {
          max = val;
          maxInclusive = /^(?:小于等于|不大于|不高于|不超过|不超出|<=)$/.test(um[1]);
          hasExplicitRange = true;
        }
      } else if (upm) {
        const val = parseZhOrArabicNumber(upm[1]);
        if (val !== null && val > 0 && (min === null || Math.abs(val - min) > 1e-9)) {
          max = val;
          maxInclusive = true;
          softInclusiveUpper = /^(?:以内|以下|之内|内)$/.test(upm[2]);
          hasExplicitRange = true;
        }
      }
    }
  }

  if (eventPhase === 'after' && max === null) {
    max = 0;
    maxInclusive = true;
    hasExplicitRange = true;
  } else if (eventPhase === 'before' && min === null) {
    min = 0;
    minInclusive = false;
    hasExplicitRange = true;
  }

  const metricRange = hasExplicitRange
    ? { min, minInclusive, max, maxInclusive, softInclusiveUpper, unitHint }
    : null;

  const isFullFreeWaivePhrase = /免收(?:门票|票价|入场|全部|所有|费(?=$|[，,。；;！!]))/.test(s);
  const isWaiveFeePhrase =
    !isFullFreeWaivePhrase &&
    /(?:免收|免除|免去|免)(?:手续|配送|运|服务|附加|管理|超时|占位|改签|退改|邮)费|免费(?:配送|送货|取消|退改|邮寄)|免邮|包邮|不收(?:手续|配送|运|服务)费|无(?:手续|配送|运|服务)费|(?:手续|配送|运|服务|附加)费(?:为|是)?\s*0(?![\d.])|免收(?=$|[，,。；;！!])/.test(s);
  let expectedOutcome = null;

  if (!isWaiveFeePhrase && (isFullFreeWaivePhrase || /(?:免费|免单|(?<!\d)0\s*元|返回\s*0(?![\d.])|为\s*0(?![\d.])|不予退款|不退款|不支持退款|全损|\bfree\b)/i.test(s))) {
    expectedOutcome = { kind: 'zero' };
  }
  if (!expectedOutcome) {
    if (/(?:半价|五折|5折|half\s*price)/i.test(s)) {
      expectedOutcome = { kind: 'multiply_ratio', ratio: 0.5 };
    } else {
      const zheM = new RegExp(`(?:打|享|按)?\\s*(${ZH_OR_NUM_TOKEN})\\s*折`).exec(s);
      if (zheM) {
        const z = parseZhOrArabicNumber(zheM[1]);
        const r = z !== null && z > 0 && z < 10 ? z / 10 : z !== null && z >= 10 && z < 100 ? z / 100 : null;
        if (r !== null) expectedOutcome = { kind: 'multiply_ratio', ratio: Number(r.toFixed(6)) };
      }
    }
  }
  if (!expectedOutcome && !isPerStepExcess) {
    const dedPctM = new RegExp(`(?:扣|扣除|扣取|扣减|减免|优惠|抵扣)[^，,。；;]{0,10}?(${ZH_OR_NUM_TOKEN})\\s*(%|％)`).exec(s);
    const surPctM = !dedPctM ? new RegExp(`(?:加收|上浮|加价|另收)[^，,。；;]{0,10}?(${ZH_OR_NUM_TOKEN})\\s*(%|％)`).exec(s) : null;
    const rawPctM = !dedPctM && !surPctM ? new RegExp(`(?:按|收取|支付|退还|返还|收|退|付)[^，,。；;]{0,10}?(${ZH_OR_NUM_TOKEN})\\s*(%|％)`).exec(s) : null;
    if (dedPctM) {
      const p = parseZhOrArabicNumber(dedPctM[1]);
      if (p !== null && p > 0 && p < 100) {
        expectedOutcome = {
          kind: 'multiply_ratio',
          ratio: Number((1 - p / 100).toFixed(6)),
          feeRatio: Number((p / 100).toFixed(6)),
          isDeduction: true,
          rawPercent: p,
        };
      }
    } else if (surPctM) {
      const p = parseZhOrArabicNumber(surPctM[1]);
      if (p !== null && p > 0) {
        expectedOutcome = {
          kind: 'multiply_ratio',
          ratio: Number((1 + p / 100).toFixed(6)),
          feeRatio: Number((p / 100).toFixed(6)),
          isSurcharge: true,
          rawPercent: p,
        };
      }
    } else if (rawPctM) {
      const p = parseZhOrArabicNumber(rawPctM[1]);
      if (p !== null && p > 0) {
        const isChargeFee = /(?:收取|收|扣|扣除|扣取|扣减)[^，,。；;]{0,10}?(?:手续|服务|退改|违约|管理)费/.test(s);
        expectedOutcome = {
          kind: 'multiply_ratio',
          ratio: isChargeFee ? Number((1 - p / 100).toFixed(6)) : Number((p / 100).toFixed(6)),
          feeRatio: Number((p / 100).toFixed(6)),
          isChargeFee,
          rawPercent: p,
        };
      }
    }
  }
  if (!expectedOutcome && !isPerStepExcess && !isPerUnitRate) {
    const addM = new RegExp(`(?:加收|另收|额外收取|增收|加价|加)\\s*(${ZH_OR_NUM_TOKEN})(?![\\d.零〇一二两三四五六七八九十百千万%％/每折])\\s*(?:元|块|刀|美元|usd|cny|rmb)?`, 'i').exec(s);
    if (addM) {
      const d = parseZhOrArabicNumber(addM[1]);
      if (d !== null && d > 0) expectedOutcome = { kind: 'add_fixed', delta: d };
    }
  }
  if (!expectedOutcome && !isOutputCapOrFloor && !isPerUnitRate) {
    const subM = new RegExp(`(?:立减|减免|优惠|扣减|扣除|减)\\s*(${ZH_OR_NUM_TOKEN})(?![\\d.零〇一二两三四五六七八九十百千万%％/每折])\\s*(?:元|块|刀|美元|usd|cny|rmb)?`, 'i').exec(s);
    if (subM) {
      const d = parseZhOrArabicNumber(subM[1]);
      if (d !== null && d > 0) expectedOutcome = { kind: 'sub_fixed', delta: d };
    }
  }
  if (!expectedOutcome) {
    if (isWaiveFeePhrase || /(?:全额退款|全额退|全价|全额|原价|原额|不加收|full\s*(?:price|refund))/i.test(s)) {
      expectedOutcome = { kind: 'identity', isWaiveFee: isWaiveFeePhrase };
    }
  }

  return { subjectRole, privilegedTag, eventPhase, unconditionalMetric, isFallbackClause, unitHint, metricRange, expectedOutcome };
}

export function analyzeRequirementClauseSemantics(req, allReqs = [], contract = null) {
  const clause = String(req?.clause || '').trim();
  const isAgg = isAggregateGoalClause(req, allReqs, contract);
  const isMetaDirective = !isAgg && isMetaDirectiveClause(clause);
  const isOutputSpec = !isAgg && !isMetaDirective && isOutputSpecClause(clause, allReqs);
  const isImmut =
    req.kind === 'immutability_preserve_data' ||
    (/(?:不改动|不能改动|不得改动|不能修改|不得修改|不改变|不能改变).*(?:原|输入)/.test(clause) &&
      !/(?:输出|返回).*0\s*冲突/.test(clause));
  const isBlank = req.kind === 'filter_or_constraint' && BLANK_CLAUSE_RE.test(clause);
  const isDedup = req.kind === 'idempotency_no_duplicate';
  const isOrder = /^(?:保持原顺序|保持原有顺序|保持顺序|按原顺序|原顺序输出|顺序不变|保留原序|keep\s+order|preserve\s+order)$/i.test(clause);
  const isCleaningOrthogonal = isImmut || isBlank || isDedup || isOrder;

  const dims = [];
  const numericAnchors = [];
  const addNum = (n) => {
    if (typeof n === 'number' && Number.isFinite(n) && !numericAnchors.includes(n)) numericAnchors.push(n);
  };
  const anchorText = clause
    .replace(/^\s*(?:\d{1,2}\s*[.、)）]\s*)+/, '')
    .replace(/(?:重复出现|连续出现|出现|重复|重试|尝试|修改|改动|改了|点击|按下?|触发|运行|执行|跑)\s*\d+\s*(?:遍|次|回|轮|步|个问题|条|项)/g, ' ')
    .replace(/第\s*\d+\s*(?:步|阶段|期|版|轮|次|条|项)/g, ' ');
  for (const nm of anchorText.matchAll(/\d+(?:\.\d+)?/g)) addNum(Number(nm[0]));

  const bodyClause =
    clause.replace(/^(?:请|帮我|帮忙)?(?:修复|修改|改进|优化|调整|开发|实现|处理|检查|完善)[^：:，,。；;]{0,28}[：:]\s*/, '').trim() || clause;
  let structuredRule = {
    subjectRole: 'any',
    eventPhase: null,
    unconditionalMetric: false,
    unitHint: null,
    metricRange: null,
    expectedOutcome: null,
  };

  if (!isAgg && !isMetaDirective && !isOutputSpec && !isCleaningOrthogonal) {
    structuredRule = extractClauseMetricRangeAndOutcome(bodyClause);
    const roundMatch = new RegExp(`(?:不足|不满|不到|未满|少于)\\s*(${ZH_OR_NUM_TOKEN})\\s*([\\u4e00-\\u9fa5A-Za-z]{0,4}?)[^，,。；;]{0,8}?(?:按|算作|计作|计为|视为|进位为|取整为)\\s*(${ZH_OR_NUM_TOKEN})`).exec(bodyClause);
    if (roundMatch) {
      const stepA = parseZhOrArabicNumber(roundMatch[1]);
      const stepB = parseZhOrArabicNumber(roundMatch[3]);
      const step = stepA && stepB && Math.abs(stepA - stepB) < 1e-9 ? stepA : (stepB || stepA || 1);
      addNum(step);
      dims.push({ type: 'rounding_step', mode: 'ceil', step, unitText: roundMatch[2] || '' });
    } else if (/(?:向上取整|进一法|进位取整|Math\.ceil|ceil\b)/i.test(clause)) {
      dims.push({ type: 'rounding_step', mode: 'ceil', step: 1, unitText: '' });
    } else if (/(?:向下取整|去尾法|截断小数|Math\.floor|floor\b)/i.test(clause)) {
      dims.push({ type: 'rounding_step', mode: 'floor', step: 1, unitText: '' });
    } else if (/(?:四舍五入|Math\.round|round\b)/i.test(clause)) {
      dims.push({ type: 'rounding_step', mode: 'round', step: 1, unitText: '' });
    }

    const excessPerRe = new RegExp(`(?<!(?:不得|不能|不|未))(?:超出|超过|高于|大于|续|额外)[^，,。；;]{0,14}?每(?!(?:单|笔))\\s*(?:(?:满|增加|多|超出|超过)\\s*(${ZH_OR_NUM_TOKEN})|(?!(?:满|增加|多|超出|超过))(${ZH_OR_NUM_TOKEN})?)\\s*([\\u4e00-\\u9fa5A-Za-z]{1,4}?)[^，,。；;]{0,8}?(?:加收|加|增收|收费|收|计费|加价|按|为)\\s*(${ZH_OR_NUM_TOKEN})\\s*(%|％)?`);
    const excessM = excessPerRe.exec(clause);
    if (excessM) {
      const rawStepTok = excessM[1] || excessM[2];
      const step = rawStepTok ? parseZhOrArabicNumber(rawStepTok) : 1;
      const rateRaw = parseZhOrArabicNumber(excessM[4]);
      const isPct = Boolean(excessM[5]);
      const thrM = new RegExp(`(?:超出|超过|高于|大于)\\s*(?:首|前|起)?\\s*(${ZH_OR_NUM_TOKEN})?\\s*[\\u4e00-\\u9fa5A-Za-z]{0,4}`).exec(clause);
      let threshold = thrM && thrM[1] ? parseZhOrArabicNumber(thrM[1]) : null;
      if (threshold === null && /(?:超出|超过)首/.test(clause)) threshold = 1;
      if (threshold !== null) addNum(threshold);
      if (step !== null) addNum(step);
      if (rateRaw !== null) addNum(rateRaw);
      dims.push({
        type: 'excess_tier',
        threshold,
        step: step || 1,
        stepRate: isPct && rateRaw !== null ? rateRaw / 100 : rateRaw,
        rateKind: isPct ? 'percent' : 'additive_per_step',
        unitText: excessM[3] || '',
      });
    }

    const baseBundleRe = new RegExp(`(首|前|起步|基础|起算)\\s*(${ZH_OR_NUM_TOKEN})?\\s*([\\u4e00-\\u9fa5A-Za-z]{1,4}?)[^，,。；;]{0,8}?(?:收费|收|为|计费|价格|费|价)\\s*(${ZH_OR_NUM_TOKEN})(?![\\u4e00-\\u9fa5]{0,2}\\s*\\/\\s*[\\u4e00-\\u9fa5A-Za-z])`);
    const basePerRe = new RegExp(`(?:首|前|基础)\\s*(${ZH_OR_NUM_TOKEN})\\s*([\\u4e00-\\u9fa5A-Za-z]{1,4}?)[^，,。；;]{0,6}?每\\s*([\\u4e00-\\u9fa5A-Za-z]{1,4}?)[^，,。；;]{0,6}?(?:收费|收|为|计费)?\\s*(${ZH_OR_NUM_TOKEN})`);
    const basePerM = basePerRe.exec(clause);
    const baseM = !excessM ? baseBundleRe.exec(clause) : null;
    if (basePerM && !excessM) {
      const lim = parseZhOrArabicNumber(basePerM[1]);
      const val = parseZhOrArabicNumber(basePerM[4]);
      if (lim !== null && val !== null) {
        addNum(lim);
        addNum(val);
        dims.push({ type: 'base_tier', baseLimit: lim, baseValue: val, baseMode: 'per_unit', unitText: basePerM[2] || '' });
      }
    } else if (baseM && !/(?:超出|超过)/.test(clause.slice(0, baseM.index + 2))) {
      const prefixWord = baseM[1];
      const explicitLim = baseM[2] ? parseZhOrArabicNumber(baseM[2]) : null;
      const lim = explicitLim !== null ? explicitLim : (prefixWord === '首' ? 1 : null);
      const val = parseZhOrArabicNumber(baseM[4]);
      if (lim !== null && val !== null) {
        addNum(lim);
        addNum(val);
        dims.push({ type: 'base_tier', baseLimit: lim, baseValue: val, baseMode: 'flat_bundle', unitText: baseM[3] || '' });
      }
    }

    const isConditionalActionClause = Boolean(structuredRule.metricRange && structuredRule.expectedOutcome);
    const isDiscountCap = /(?:优惠|减免|立减|抵扣|折扣)[^，,。；;]{0,6}(?:最高|封顶|上限|最多|不超过|不得超过)|(?:最高|最多|封顶|上限)[^，,。；;]{0,4}(?:优惠|减免|立减|抵扣|折扣)/.test(clause);
    const capM = !isConditionalActionClause
      ? new RegExp(`(?:最高|封顶|上限|最多|不得超过|不能超过|不超过|不得高于|至多)[^\\d一二两三四五六七八九十百千万]{0,6}(${ZH_OR_NUM_TOKEN})`).exec(clause)
      : null;
    if (capM) {
      const lim = parseZhOrArabicNumber(capM[1]);
      if (lim !== null) {
        addNum(lim);
        dims.push({ type: isDiscountCap ? 'discount_cap' : 'cap_max', limit: lim });
      }
    }

    const floorM = !isConditionalActionClause
      ? new RegExp(`(?:最低|保底|下限|至少|不少于|不低于|不得低于|不能低于)[^\\d一二两三四五六七八九十百千万]{0,6}(${ZH_OR_NUM_TOKEN})`).exec(clause)
      : null;
    if (floorM) {
      const lim = parseZhOrArabicNumber(floorM[1]);
      if (lim !== null) {
        addNum(lim);
        dims.push({ type: 'floor_min', limit: lim });
      }
    }

    const manJianM = new RegExp(`(?:满|达到|不低于|>=)\\s*(${ZH_OR_NUM_TOKEN})[^，,。；;]{0,6}?(?:减|立减|优惠|扣减)\\s*(${ZH_OR_NUM_TOKEN})`).exec(clause);
    const manZheM = new RegExp(`(?:满|达到|超过|大于)\\s*(${ZH_OR_NUM_TOKEN})[^，,。；;]{0,8}?(?:打|享)?\\s*(${ZH_OR_NUM_TOKEN})\\s*折`).exec(clause);
    if (manJianM) {
      const thr = parseZhOrArabicNumber(manJianM[1]);
      const amt = parseZhOrArabicNumber(manJianM[2]);
      if (thr !== null && amt !== null) {
        addNum(thr);
        addNum(amt);
        dims.push({ type: 'threshold_discount', threshold: thr, amount: amt, rate: null });
      }
    } else if (manZheM) {
      const thr = parseZhOrArabicNumber(manZheM[1]);
      const zhe = parseZhOrArabicNumber(manZheM[2]);
      const rate = zhe !== null && zhe > 0 && zhe < 10 ? zhe / 10 : zhe !== null && zhe >= 10 && zhe < 100 ? zhe / 100 : null;
      if (thr !== null && rate !== null) {
        addNum(thr);
        dims.push({ type: 'threshold_discount', threshold: thr, amount: null, rate });
      }
    }

    if (!excessM && !manJianM && !manZheM) {
      const pctM = new RegExp(`(?:按|收取|扣|扣除|提成|手续费|税率|佣金)[^，,。；;]{0,12}?(${ZH_OR_NUM_TOKEN})\\s*(%|％)`).exec(clause);
      if (pctM) {
        const p = parseZhOrArabicNumber(pctM[1]);
        if (p !== null) {
          addNum(p);
          dims.push({ type: 'percent_rate', rate: p / 100, isDeduction: /(?:扣|扣除)/.test(clause) });
        }
      }
    }

    const aboveM = new RegExp(`(?<!(?:不得|不能|不要|不可|不|未))(?:超过|超出|大于|高于|满|以上|>=|>)\\s*(${ZH_OR_NUM_TOKEN})`).exec(clause);
    const abovePostM = new RegExp(`(${ZH_OR_NUM_TOKEN})\\s*[\\u4e00-\\u9fa5A-Za-z]{0,4}?\\s*(?:以上|及以上|之外|以外)`).exec(clause);
    let aboveAnchorVal = null;
    if ((aboveM || abovePostM) && !excessM && !manJianM && !manZheM && !capM && !floorM) {
      const rawA = aboveM ? aboveM[1] : abovePostM[1];
      const a = parseZhOrArabicNumber(rawA);
      if (a !== null && a >= 0) {
        addNum(a);
        aboveAnchorVal = a;
        dims.push({ type: 'range_above', lowerBound: a, inclusive: /(?:满|以上|及以上|>=)/.test((aboveM || abovePostM)[0]) });
      }
    }

    const belowM = new RegExp(`(?<!(?:不得|不能|不要|不可|不|未))(?:未满|不满|小于|低于|不足|以内|以下|<=|<)\\s*(${ZH_OR_NUM_TOKEN})`).exec(clause);
    if (belowM && !roundMatch && !capM && !floorM && !/(?:为0|为\s*0|负数|零)/.test(clause)) {
      const b = parseZhOrArabicNumber(belowM[1]);
      if (b !== null && b > 0 && (aboveAnchorVal === null || Math.abs(b - aboveAnchorVal) > 1e-9)) {
        addNum(b);
        dims.push({ type: 'range_below', upperBound: b, inclusive: /(?:以内|以下|<=)/.test(belowM[0]) });
      }
    }
    const belowPostM = new RegExp(`(${ZH_OR_NUM_TOKEN})\\s*[\\u4e00-\\u9fa5A-Za-z]{0,4}?\\s*(?:以内|以下|之内|(?<![国省市区县院校园店厂部])内(?![容部存核]))`).exec(clause);
    if (belowPostM && !dims.some((d) => d.type === 'range_below') && !roundMatch && !capM && !floorM) {
      const b = parseZhOrArabicNumber(belowPostM[1]);
      if (b !== null && b > 0 && (aboveAnchorVal === null || Math.abs(b - aboveAnchorVal) > 1e-9)) {
        addNum(b);
        dims.push({ type: 'range_below', upperBound: b, inclusive: true });
      }
    }

    const isZeroNeg =
      /(?:为\s*0|为\s*零|等于\s*0|<=?\s*0|负数|负值|非正|非法|无效|越界|超限|不足时|库存不足|(?:开[始课启]|生效|截止|过期|超时)后)/.test(clause) &&
      /(?:报错|抛错|抛出|异常|拒绝|拦截|禁止|不支持|返回\s*0|返回\s*false|返回\s*null|失败|错误|throw|reject|error)/i.test(clause);
    if (isZeroNeg) {
      const appliesToZero = /(?:为\s*0|为\s*零|等于\s*0|<=\s*0|非正|不大于\s*0|0\s*或\s*负|零\s*或\s*负|(?:开[始课启]|生效|截止|过期|超时)后)/.test(clause);
      const appliesToNegative = /(?:负数|负值|小于\s*0|<\s*0|<=\s*0|非正)/.test(clause);
      dims.push({
        type: 'zero_or_negative_guard',
        expectThrow: /(?:报错|抛错|抛出|异常|throw|reject)/i.test(clause),
        expectZero: /(?:返回\s*0|为\s*0|0元)/.test(clause),
        appliesToZero: appliesToZero || !appliesToNegative,
        appliesToNegative: appliesToNegative || !appliesToZero,
      });
    }

    const discreteTokens = [];
    for (const tm of clause.matchAll(/\b([A-Za-z][A-Za-z0-9_-]{1,20})\b/g)) {
      const tok = tm[1];
      if (!/^(?:node|mjs|js|ts|json|csv|txt|cli|npm|run|test|true|false)$/i.test(tok)) discreteTokens.push(tok.toLowerCase());
    }
    for (const cm of clause.matchAll(/(会员|VIP|普通用户|新用户|老用户|周末|工作日|节假日|夜间|加急|偏远|取消|退款|已发货|未支付|已签收|免收|免费|全额|原价)/gi)) {
      discreteTokens.push(cm[1].toLowerCase());
    }
    if (discreteTokens.length > 0 && dims.length === 0) {
      dims.push({ type: 'boolean_or_enum_branch', tokens: [...new Set(discreteTokens)] });
    }
    if (dims.length === 0) {
      dims.push({ type: 'generic_distinct_rule', anchors: [...numericAnchors], tokens: [...new Set(discreteTokens)] });
    }
  }

  return {
    reqId: req.id,
    clause,
    bodyClause,
    kind: req.kind,
    isAggregateGoal: isAgg,
    isMetaDirective,
    isOutputSpec,
    isCleaningOrthogonal,
    ruleDimensions: dims,
    numericAnchors,
    discreteTokens: [...new Set(dims.flatMap((d) => d.tokens || []))],
    ...structuredRule,
  };
}

function synthesizeDeterministicNumericOracle(analyzedList = [], contract = null) {
  const nonAgg = (analyzedList || []).filter((a) => !a.isAggregateGoal && !a.isMetaDirective && !a.isOutputSpec);
  if (nonAgg.length === 0) return null;
  if (nonAgg.some((a) => a.isCleaningOrthogonal)) return null;
  if (Array.isArray(contract?.declaredEntrypoints) && contract.declaredEntrypoints.length > 0) return null;

  const extraConditionRe = /(?:会员|\bvip\b|普通用户|新用户|老用户|偏远|加急|夜间|周末|节假日|折扣码|优惠券|地区|城市|类型|等级|角色|状态|退款|取消|权重|积分|阶梯二|第二档|第三档|不同|(?:开[始课启]|生效|截止|过期|超时)[前后])/i;
  for (const a of nonAgg) {
    if (extraConditionRe.test(a.clause)) return null;
    if (a.ruleDimensions.some((d) => d.type === 'generic_distinct_rule' || d.type === 'boolean_or_enum_branch')) {
      return null;
    }
  }

  let baseTier = null;
  let baseReqId = null;
  let excessTier = null;
  let excessReqId = null;
  let roundingStep = null;
  let roundingReqId = null;
  let capMax = null;
  let capReqId = null;
  let discountCap = null;
  let discountCapReqId = null;
  let floorMin = null;
  let floorReqId = null;
  let thresholdDiscount = null;
  let discountReqId = null;
  let percentRate = null;
  let percentReqId = null;
  let zeroNegGuard = null;
  let zeroNegReqId = null;
  let rangeBelow = null;
  let rangeBelowReqId = null;

  for (const a of nonAgg) {
    for (const d of a.ruleDimensions) {
      if (d.type === 'base_tier') {
        if (baseTier) return null;
        baseTier = d;
        baseReqId = a.reqId;
      } else if (d.type === 'excess_tier') {
        if (excessTier) return null;
        excessTier = d;
        excessReqId = a.reqId;
      } else if (d.type === 'rounding_step') {
        if (roundingStep) return null;
        roundingStep = d;
        roundingReqId = a.reqId;
      } else if (d.type === 'cap_max') {
        if (capMax) return null;
        capMax = d;
        capReqId = a.reqId;
      } else if (d.type === 'discount_cap') {
        if (discountCap) return null;
        discountCap = d;
        discountCapReqId = a.reqId;
      } else if (d.type === 'floor_min') {
        if (floorMin) return null;
        floorMin = d;
        floorReqId = a.reqId;
      } else if (d.type === 'threshold_discount') {
        if (thresholdDiscount) return null;
        thresholdDiscount = d;
        discountReqId = a.reqId;
      } else if (d.type === 'percent_rate') {
        if (percentRate) return null;
        percentRate = d;
        percentReqId = a.reqId;
      } else if (d.type === 'zero_or_negative_guard') {
        zeroNegGuard = d;
        zeroNegReqId = a.reqId;
      } else if (d.type === 'range_below') {
        rangeBelow = d;
        rangeBelowReqId = a.reqId;
      } else {
        return null;
      }
    }
  }

  const clampVal = (v) => {
    let out = v;
    if (floorMin && out < floorMin.limit) out = floorMin.limit;
    if (capMax && out > capMax.limit) out = capMax.limit;
    return out;
  };

  const appendZeroNegProbes = (probes, addProbe) => {
    if (!zeroNegGuard) return;
    if (zeroNegGuard.appliesToZero) addProbe('oracle-zero', 0, [zeroNegReqId], '零值边界验证');
    if (zeroNegGuard.appliesToNegative) addProbe('oracle-neg', -1, [zeroNegReqId], '负值边界验证');
  };

  if (baseTier && excessTier && excessTier.rateKind === 'additive_per_step' && excessTier.stepRate !== null && !discountCap) {
    const baseLimit = baseTier.baseLimit;
    const thr = excessTier.threshold !== null ? excessTier.threshold : baseLimit;
    if (Math.abs(thr - baseLimit) > 1e-9) return null;
    const step = excessTier.step || 1;
    const roundStep = roundingStep ? roundingStep.step || step : step;
    if (roundingStep && Math.abs(roundStep - step) > 1e-9 && Math.abs(baseLimit % roundStep) > 1e-9) return null;

    const evalFn = (x) => {
      if ((x === 0 && zeroNegGuard?.appliesToZero) || (x < 0 && zeroNegGuard?.appliesToNegative)) {
        if (zeroNegGuard.expectThrow) return { expectThrow: true };
        if (zeroNegGuard.expectZero) return { value: 0 };
      }
      const basePart = baseTier.baseMode === 'per_unit' ? Math.min(x, baseLimit) * baseTier.baseValue : baseTier.baseValue;
      let excessPart = 0;
      if (x > baseLimit) {
        const rawExcess = x - baseLimit;
        let effExcess = rawExcess;
        if (roundingStep?.mode === 'ceil') effExcess = Math.ceil(rawExcess / roundStep - 1e-12) * roundStep;
        else if (roundingStep?.mode === 'floor') effExcess = Math.floor(rawExcess / roundStep + 1e-12) * roundStep;
        else if (roundingStep?.mode === 'round') effExcess = Math.round(rawExcess / roundStep) * roundStep;
        excessPart = (effExcess / step) * excessTier.stepRate;
      }
      return { value: clampVal(Number((basePart + excessPart).toFixed(8))) };
    };

    const probes = [];
    const addProbe = (probeId, x, reqIds, ruleDesc) => {
      const r = evalFn(x);
      probes.push({ probeId, input: x, expected: r.value, expectThrow: Boolean(r.expectThrow), coversReqIds: [...new Set(reqIds.filter(Boolean))], ruleDesc });
    };
    addProbe('oracle-base', baseLimit, [baseReqId], '基础档边界');
    const ex1 = Number((baseLimit + step).toFixed(6));
    const ex2 = Number((baseLimit + step * 2).toFixed(6));
    addProbe('oracle-excess-1', ex1, [excessReqId], '续档单步增量');
    addProbe('oracle-excess-2', ex2, [excessReqId], '续档多步增量');
    if (roundingStep) {
      const frac1 = Number((baseLimit + step + roundStep * 0.1).toFixed(6));
      const frac2 = Number((baseLimit + roundStep * 0.25).toFixed(6));
      addProbe('oracle-round-1', frac1, [roundingReqId, excessReqId], '非整步进位/取整验证1');
      addProbe('oracle-round-2', frac2, [roundingReqId, excessReqId], '非整步进位/取整验证2');
    }
    if (capMax && excessTier.stepRate > 0) {
      const baseVal = baseTier.baseMode === 'per_unit' ? baseLimit * baseTier.baseValue : baseTier.baseValue;
      const neededSteps = Math.max(2, Math.ceil((capMax.limit - baseVal) / excessTier.stepRate) + 3);
      addProbe('oracle-cap', Number((baseLimit + neededSteps * step).toFixed(6)), [capReqId], '封顶上限验证');
    }
    appendZeroNegProbes(probes, addProbe);
    return {
      model: 'piecewise_base_excess',
      summary: `base(${baseLimit}->${baseTier.baseValue}) + excess(step=${step},roundStep=${roundStep},rate=${excessTier.stepRate},round=${roundingStep?.mode || 'none'})`,
      evalFn,
      probes,
    };
  }

  if (thresholdDiscount && !baseTier && !excessTier) {
    const thr = thresholdDiscount.threshold;
    const evalFn = (x) => {
      if ((x === 0 && zeroNegGuard?.appliesToZero) || (x < 0 && zeroNegGuard?.appliesToNegative)) {
        if (zeroNegGuard.expectThrow) return { expectThrow: true };
        if (zeroNegGuard.expectZero) return { value: 0 };
      }
      let out = x;
      if (x >= thr) {
        let discountVal = thresholdDiscount.amount !== null ? thresholdDiscount.amount : x * (1 - thresholdDiscount.rate);
        if (discountCap && discountVal > discountCap.limit) discountVal = discountCap.limit;
        out = x - discountVal;
      }
      return { value: clampVal(Number(out.toFixed(8))) };
    };
    const probes = [];
    const addProbe = (probeId, x, reqIds, ruleDesc) => {
      const r = evalFn(x);
      probes.push({ probeId, input: x, expected: r.value, expectThrow: Boolean(r.expectThrow), coversReqIds: [...new Set(reqIds.filter(Boolean))], ruleDesc });
    };
    const lowX = Number((thr * 0.5).toFixed(4));
    addProbe('oracle-below-threshold', lowX, [rangeBelowReqId || discountReqId], '未达门槛原价验证');
    addProbe('oracle-at-threshold', thr, [discountReqId], '恰达门槛优惠验证');
    addProbe('oracle-above-threshold', Number((thr * 1.5).toFixed(4)), [discountReqId], '超出门槛优惠验证');
    if (discountCap && thresholdDiscount.rate !== null && thresholdDiscount.rate < 1) {
      const capTriggerX = Math.max(thr * 2, Math.ceil((discountCap.limit / (1 - thresholdDiscount.rate)) / 100) * 100 + 100);
      addProbe('oracle-discount-cap', capTriggerX, [discountCapReqId, discountReqId], '优惠封顶验证');
    }
    appendZeroNegProbes(probes, addProbe);
    return {
      model: 'threshold_discount',
      summary: `threshold(${thr},amt=${thresholdDiscount.amount},rate=${thresholdDiscount.rate},dCap=${discountCap?.limit ?? 'none'})`,
      evalFn,
      probes,
    };
  }

  if (percentRate && !baseTier && !excessTier && !thresholdDiscount && !percentRate.isDeduction && !discountCap) {
    const rate = percentRate.rate;
    const evalFn = (x) => {
      if ((x === 0 && zeroNegGuard?.appliesToZero) || (x < 0 && zeroNegGuard?.appliesToNegative)) {
        if (zeroNegGuard.expectThrow) return { expectThrow: true };
        if (zeroNegGuard.expectZero) return { value: 0 };
      }
      return { value: clampVal(Number((x * rate).toFixed(8))) };
    };
    const probes = [];
    const addProbe = (probeId, x, reqIds, ruleDesc) => {
      const r = evalFn(x);
      probes.push({ probeId, input: x, expected: r.value, expectThrow: Boolean(r.expectThrow), coversReqIds: [...new Set(reqIds.filter(Boolean))], ruleDesc });
    };
    let midX = 1000;
    if (floorMin && capMax && rate > 0) {
      const rawMid = ((floorMin.limit + capMax.limit) / 2) / rate;
      const cand = Math.round(rawMid / 100) * 100;
      if (cand > 0 && cand * rate > floorMin.limit && cand * rate < capMax.limit) midX = cand;
      else midX = Math.max(10, Math.round(rawMid / 10) * 10);
    }
    addProbe('oracle-percent-mid', midX, [percentReqId], '中间比例计算验证');
    if (floorMin && rate > 0) {
      addProbe('oracle-floor', Math.max(1, Math.floor((floorMin.limit * 0.5) / rate)), [floorReqId], '保底下限验证');
    }
    if (capMax && rate > 0) {
      addProbe('oracle-cap', Math.ceil(((capMax.limit * 2) / rate) / 100) * 100, [capReqId], '封顶上限验证');
    }
    appendZeroNegProbes(probes, addProbe);
    return {
      model: 'percent_clamp',
      summary: `percent(${rate},floor=${floorMin?.limit ?? 'none'},cap=${capMax?.limit ?? 'none'})`,
      evalFn,
      probes,
    };
  }

  return null;
}

function isPureStaticConstantSource(src) {
  const clean = stripCommentsAndTestTitles(src);
  if (/\bfunction\b|=>|\bclass\b|\breturn\b|\bthrow\b|\bnew\s+Function\b|\beval\s*\(|\bif\s*\(|\bfor\s*\(|\bwhile\s*\(|\bswitch\s*\(|\bprocess\.|\bconsole\.|\bwriteFile|\breadFile|\bspawn|\bexec|(?:^|[,{;\s])(?:async\s+)?(?:get\s+|set\s+)?[A-Za-z_$][\w$]*\s*\([^)]*\)\s*\{/i.test(clean)) {
    return false;
  }
  return /\bexport\s+(?:const|let|var|default)\b|\bmodule\.exports\s*=/.test(clean);
}

function checkClauseCoveredByExecutedEvidence(req, passedCaseNames, executedTestSources, candidateArtifactSources = [], rootDir = '', allReqs = [], contract = null) {
  if (!Array.isArray(passedCaseNames) || passedCaseNames.length === 0) return false;
  const executableBodies = executedTestSources.map((s) => stripCommentsAndTestTitles(s)).filter(Boolean);
  const codeBlob = executableBodies.join('\n');
  if (!codeBlob.trim()) return false;
  const hasRealAssertion = /\bassert\b|\bexpect\s*\(|process\.exit\s*\(\s*[1-9]/.test(codeBlob);
  const invokesArtifactOrCli = /\bimport\b|\brequire\s*\(|\bspawn(?:Sync)?\b|\bexec(?:File)?(?:Sync)?\b/.test(codeBlob);
  if (!hasRealAssertion || !invokesArtifactOrCli) return false;

  const { outputAssertions } = extractOutputAssertionFacts(codeBlob, rootDir);
  const allArtifactsAreStaticConstants =
    candidateArtifactSources.length > 0 &&
    candidateArtifactSources.every((src) => isPureStaticConstantSource(src));
  const activeOutputAssertions = outputAssertions.filter(
    (a) => a.callsFnInline || a.refsOutputVar || (allArtifactsAreStaticConstants && a.isDirectConstIdentifier),
  );
  const concreteOutputAssertions = activeOutputAssertions.filter((a) => a.isConcreteValueAssertion);
  const hasNegativeGuardAssertion =
    /\bassert\.(?:throws|rejects|notEqual|notStrictEqual)\s*\(/.test(codeBlob) ||
    /\.status\s*!==\s*0|\.exitCode\s*!==\s*0/.test(codeBlob);

  const clauseImmutabilityLike =
    req.kind === 'immutability_preserve_data' ||
    /(?:不改动|不能改动|不得改动|不能修改|不得修改|不改变|不能改变).*(?:原|输入)/.test(req.clause || '');
  if (clauseImmutabilityLike && !/(?:输出|返回).*0\s*冲突/.test(req.clause || '')) {
    return hasPostCallInputImmutabilityAssertion(codeBlob);
  }

  if (req.kind === 'filter_or_constraint') {
    const isBlankFilteringClause = BLANK_CLAUSE_RE.test(req.clause || '');
    if (isBlankFilteringClause) {
      return concreteOutputAssertions.some(
        (a) => hasBlankStringSample(a.boundInput) && !arrayLiteralContainsBlankString(a.secondArg),
      );
    }
    const sem = analyzeRequirementClauseSemantics(req, allReqs, contract);
    if (sem.ruleDimensions.some((d) => d.type === 'zero_or_negative_guard')) {
      return hasNegativeGuardAssertion || concreteOutputAssertions.some((a) => /(?:^|[\s,(])(?:0|-\d)/.test(a.boundInput || ''));
    }
    if (hasNegativeGuardAssertion) return true;
    return concreteOutputAssertions.some((a) => Boolean(a.boundInput) || allArtifactsAreStaticConstants);
  }

  if (req.kind === 'idempotency_no_duplicate') {
    if (concreteOutputAssertions.length === 0) return false;
    if (allArtifactsAreStaticConstants) {
      return concreteOutputAssertions.some((a) => !hasDuplicateLiteralInArrayOrObjectList(a.secondArg));
    }
    return concreteOutputAssertions.some(
      (a) =>
        !hasDuplicateLiteralInArrayOrObjectList(a.secondArg) &&
        (hasDuplicateLiteralInArrayOrObjectList(a.boundInput) || a.sameCalleeCallCount >= 2),
    );
  }

  return concreteOutputAssertions.length > 0 || hasNegativeGuardAssertion;
}

function safeUnmountSandboxJunction(junctionPath) {
  try {
    const st = lstatSync(junctionPath);
    if (st.isSymbolicLink()) {
      try {
        unlinkSync(junctionPath);
      } catch {
        rmdirSync(junctionPath);
      }
    }
  } catch {}
}

function hasTopLevelProcessExit(cleanCode) {
  let braceDepth = 0;
  let quote = '';
  for (let i = 0; i < cleanCode.length; i++) {
    const ch = cleanCode[i];
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '{') braceDepth++;
    else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
    else if (braceDepth === 0 && cleanCode.slice(i, i + 12) === 'process.exit') {
      const after = cleanCode.slice(i + 12);
      if (/^\s*(?:\(|Code\s*=)/.test(after)) return true;
    }
  }
  return false;
}

function inspectWrappableModule(root, rel) {
  if (!/\.(?:mjs|js|cjs)$/i.test(rel)) return null;
  if (/(?:^|\/)bin\//i.test(rel)) return null;
  const full = join(root, rel);
  if (!existsSync(full)) return null;
  const raw = readFileSync(full, 'utf8');
  if (/^#!/.test(raw.trimStart())) return null;
  const clean = stripCommentsAndTestTitles(raw);
  if (hasTopLevelProcessExit(clean)) return null;

  const isEsm = /\.mjs$/i.test(rel) || (/\bexport\s+/.test(clean) && !/\bmodule\.exports\b/.test(clean));
  if (isEsm) {
    const named = new Set();
    for (const m of clean.matchAll(/\bexport\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/g)) named.add(m[1]);
    for (const m of clean.matchAll(/\bexport\s+(?:const|let|var|class)\s+([A-Za-z_$][\w$]*)\b/g)) named.add(m[1]);
    for (const m of clean.matchAll(/\bexport\s*\{([^}]+)\}/g)) {
      for (const part of m[1].split(',')) {
        const seg = part.trim();
        if (!seg) continue;
        const asMatch = seg.match(/\bas\s+([A-Za-z_$][\w$]*)$/);
        const sym = asMatch ? asMatch[1] : seg.split(/\s+/)[0];
        if (sym && sym !== 'default') named.add(sym);
      }
    }
    const hasDefault = /\bexport\s+default\b/.test(clean);
    if (named.size === 0 && !hasDefault) return null;
    return { rel, format: 'esm', namedExports: [...named], hasDefault };
  }

  if (/\.cjs$/i.test(rel) || /\b(?:module\.exports|exports\.[A-Za-z_$])/.test(clean)) {
    return { rel, format: 'cjs', namedExports: [], hasDefault: true };
  }
  return null;
}

function runtimeValueContainsBlankString(v) {
  if (!Array.isArray(v)) return false;
  for (const item of v) {
    if (typeof item === 'string' && item.trim().length === 0) return true;
    if (item && typeof item === 'object') {
      for (const k of OBJ_TEXT_FIELDS) {
        if (typeof item[k] === 'string' && item[k].trim().length === 0) return true;
      }
    }
  }
  return false;
}

function runtimeValueContainsNonBlankDuplicate(v) {
  if (!Array.isArray(v) || v.length < 2) return false;
  const seenPrim = new Set();
  const seenKeys = new Set();
  for (const item of v) {
    if (typeof item === 'string') {
      const norm = item.trim().toLowerCase();
      if (!norm) continue;
      if (seenPrim.has(`s:${norm}`)) return true;
      seenPrim.add(`s:${norm}`);
    } else if (typeof item === 'number' && Number.isFinite(item)) {
      const key = `n:${item}`;
      if (seenPrim.has(key)) return true;
      seenPrim.add(key);
    } else if (item && typeof item === 'object') {
      let matchedKey = false;
      for (const k of ['id', 'invId', 'url', 'title', 'key', 'code', 'slug', 'tag', 'name']) {
        if (item[k] !== undefined && item[k] !== null) {
          const kv = String(item[k]).trim().toLowerCase();
          if (!kv) continue;
          matchedKey = true;
          const pair = `${k}:${kv}`;
          if (seenKeys.has(pair)) return true;
          seenKeys.add(pair);
        }
      }
      if (!matchedKey) {
        const rawJson = JSON.stringify(item);
        if (seenPrim.has(`o:${rawJson}`)) return true;
        seenPrim.add(`o:${rawJson}`);
      }
    }
  }
  return false;
}

function runtimeArrayHasExactNonBlankDuplicate(v) {
  if (!Array.isArray(v) || v.length < 2) return false;
  const seen = new Set();
  const seenObjKey = new Set();
  for (const item of v) {
    if (typeof item === 'string') {
      const norm = item.trim();
      if (!norm) continue;
      if (seen.has(`s:${norm}`)) return true;
      seen.add(`s:${norm}`);
    } else if (typeof item === 'number' && Number.isFinite(item)) {
      const key = `n:${item}`;
      if (seen.has(key)) return true;
      seen.add(key);
    } else if (item && typeof item === 'object') {
      let matchedKey = false;
      for (const k of ['id', 'invId', 'url', 'title', 'key', 'code', 'slug', 'tag', 'name', 'email']) {
        if (item[k] !== undefined && item[k] !== null) {
          const kv = String(item[k]).trim().toLowerCase();
          if (!kv) continue;
          matchedKey = true;
          const pair = `${k}:${kv}`;
          if (seenObjKey.has(pair)) return true;
          seenObjKey.add(pair);
        }
      }
      if (!matchedKey) {
        const raw = JSON.stringify(item);
        if (seen.has(`o:${raw}`)) return true;
        seen.add(`o:${raw}`);
      }
    }
  }
  return false;
}

function buildProbeWrapperSource(mod, origBackupName, cfgPath) {
  const sharedRuntime = `
function __snap(val) {
  try { return JSON.parse(JSON.stringify(val)); } catch { return null; }
}
function __markTrig(trigFile) {
  try { __fs.writeFileSync(trigFile, '1'); } catch {}
}
function __nextCallId(counterFile) {
  let cur = 0;
  try { if (__fs.existsSync(counterFile)) cur = Number(__fs.readFileSync(counterFile, 'utf8')) || 0; } catch {}
  try { __fs.writeFileSync(counterFile, String(cur + 1), 'utf8'); } catch {}
  return cur;
}
function __mutateOutput(mode, val, trigFile) {
  if (mode === 'wrong_content') {
    if (Array.isArray(val)) {
      __markTrig(trigFile);
      return val.length > 0 ? val.map(() => '__STUDIO_MUTATION_SENTINEL__') : ['__STUDIO_MUTATION_SENTINEL__'];
    }
    if (typeof val === 'string') { __markTrig(trigFile); return '__STUDIO_MUTATION_SENTINEL__'; }
    if (typeof val === 'number' && Number.isFinite(val)) { __markTrig(trigFile); return val + 987654; }
    if (typeof val === 'boolean') { __markTrig(trigFile); return !val; }
    if (val && typeof val === 'object' && Object.getPrototypeOf(val) === Object.prototype) {
      __markTrig(trigFile);
      const copy = { ...val };
      for (const k of Object.keys(copy)) {
        if (typeof copy[k] === 'string') copy[k] = '__STUDIO_MUTATION_SENTINEL__';
        else if (typeof copy[k] === 'number') copy[k] = copy[k] + 987654;
        else if (typeof copy[k] === 'boolean') copy[k] = !copy[k];
        else if (Array.isArray(copy[k])) copy[k] = ['__STUDIO_MUTATION_SENTINEL__'];
      }
      return copy;
    }
  } else if (mode === 'inject_blank') {
    if (Array.isArray(val)) {
      __markTrig(trigFile);
      if (val.length === 0 || val.every((x) => typeof x === 'string')) return [...val, '   '];
      if (val[0] && typeof val[0] === 'object') {
        const blankObj = { ...val[0] };
        for (const k of Object.keys(blankObj)) { if (typeof blankObj[k] === 'string') blankObj[k] = '   '; }
        return [...val, blankObj];
      }
    } else if (val && typeof val === 'object') {
      const copy = { ...val };
      let touched = false;
      for (const k of Object.keys(copy)) {
        if (Array.isArray(copy[k]) && copy[k].every((x) => typeof x === 'string')) {
          copy[k] = [...copy[k], '   '];
          touched = true;
        }
      }
      if (touched) { __markTrig(trigFile); return copy; }
    }
  } else if (mode === 'inject_duplicate') {
    if (Array.isArray(val) && val.length > 0) {
      __markTrig(trigFile);
      return [...val, val[0]];
    }
    if (val && typeof val === 'object') {
      const copy = { ...val };
      let touched = false;
      for (const k of Object.keys(copy)) {
        if (Array.isArray(copy[k]) && copy[k].length > 0) {
          copy[k] = [...copy[k], copy[k][0]];
          touched = true;
        } else if (typeof copy[k] === 'number' && /count/i.test(k)) {
          copy[k] = copy[k] + 1;
          touched = true;
        }
      }
      if (touched) { __markTrig(trigFile); return copy; }
    }
  } else if (mode === 'perturb_numeric') {
    if (typeof val === 'number' && Number.isFinite(val)) {
      __markTrig(trigFile);
      return Number((val + (Number.isInteger(val) ? -0.3 : 0.37)).toFixed(6));
    }
    if (val && typeof val === 'object' && Object.getPrototypeOf(val) === Object.prototype) {
      const copy = { ...val };
      const primaryKey = ['total', 'fee', 'amount', 'price', 'cost', 'refund', 'payable', 'finalAmount', 'result', 'value'].find(
        (k) => typeof copy[k] === 'number' && Number.isFinite(copy[k]),
      );
      if (primaryKey) {
        copy[primaryKey] = Number((copy[primaryKey] + (Number.isInteger(copy[primaryKey]) ? -0.3 : 0.37)).toFixed(6));
        __markTrig(trigFile);
        return copy;
      }
      let touched = false;
      for (const k of Object.keys(copy)) {
        if (typeof copy[k] === 'number' && Number.isFinite(copy[k])) {
          copy[k] = Number((copy[k] + (Number.isInteger(copy[k]) ? -0.3 : 0.37)).toFixed(6));
          touched = true;
        }
      }
      if (touched) { __markTrig(trigFile); return copy; }
    }
  }
  return val;
}
function __wrap(fnName, fn) {
  return function (...args) {
    let cfg = null;
    try { cfg = JSON.parse(__fs.readFileSync(__CFG_PATH, 'utf8')); } catch {}
    if (!cfg) return fn.apply(this, args);
    const callId = __nextCallId(cfg.counterFile);
    if (callId >= 250) return fn.apply(this, args);
    if (cfg.mode === 'trace') {
      const argsBefore = __snap(args);
      const undefArgIndices = [];
      for (let i = 0; i < args.length; i++) {
        if (args[i] === undefined) undefArgIndices.push(i);
      }
      try {
        const out = fn.apply(this, args);
        if (out && typeof out.then === 'function') {
          return out.then((res) => {
            try { __fs.appendFileSync(cfg.traceFile, JSON.stringify({ callId, rel: __REL, fnName, argsBefore, undefArgIndices, argsAfter: __snap(args), returnVal: __snap(res), threw: false }) + '\\n'); } catch {}
            return res;
          }, (err) => {
            try { __fs.appendFileSync(cfg.traceFile, JSON.stringify({ callId, rel: __REL, fnName, argsBefore, undefArgIndices, argsAfter: __snap(args), returnVal: null, threw: true }) + '\\n'); } catch {}
            throw err;
          });
        }
        try { __fs.appendFileSync(cfg.traceFile, JSON.stringify({ callId, rel: __REL, fnName, argsBefore, undefArgIndices, argsAfter: __snap(args), returnVal: __snap(out), threw: false }) + '\\n'); } catch {}
        return out;
      } catch (err) {
        try { __fs.appendFileSync(cfg.traceFile, JSON.stringify({ callId, rel: __REL, fnName, argsBefore, undefArgIndices, argsAfter: __snap(args), returnVal: null, threw: true }) + '\\n'); } catch {}
        throw err;
      }
    }
    const targeted = !Array.isArray(cfg.targetCallIds) || cfg.targetCallIds.includes(callId);
    if (!targeted) return fn.apply(this, args);
    if (cfg.mode === 'suppress_throw') {
      try {
        const res = fn.apply(this, args);
        if (res && typeof res.then === 'function') {
          return res.catch(() => {
            __markTrig(cfg.trigFile);
            return 0;
          });
        }
        return res;
      } catch {
        __markTrig(cfg.trigFile);
        return 0;
      }
    }
    if (cfg.mode === 'mutate_input') {
      let cloned = args;
      try { cloned = structuredClone(args); } catch {}
      const out = fn.apply(this, cloned);
      if (Array.isArray(args[0])) {
        __markTrig(cfg.trigFile);
        args[0].push('__STUDIO_MUTATED_INPUT__');
      } else if (args[0] && typeof args[0] === 'object') {
        __markTrig(cfg.trigFile);
        args[0].__studioMutatedInput = true;
      }
      return out;
    }
    const out = fn.apply(this, args);
    if (out && typeof out.then === 'function') return out.then((r) => __mutateOutput(cfg.mode, r, cfg.trigFile));
    return __mutateOutput(cfg.mode, out, cfg.trigFile);
  };
}
function __wrapExport(sym, val) {
  if (typeof val === 'function') return __wrap(sym, val);
  if (val && typeof val === 'object' && Object.getPrototypeOf(val) === Object.prototype) {
    const copy = { ...val };
    for (const k of Object.keys(copy)) {
      if (typeof copy[k] === 'function') copy[k] = __wrap(sym === 'default' ? k : sym + '.' + k, copy[k]);
    }
    return copy;
  }
  return val;
}
`;

  if (mod.format === 'esm') {
    const exportLines = mod.namedExports.map(
      (sym) => `export const ${sym} = __wrapExport(${JSON.stringify(sym)}, __orig.${sym});`,
    );
    if (mod.hasDefault) {
      exportLines.push(
        `export default __wrapExport('default', __orig.default);`,
      );
    }
    return `import * as __fs from 'node:fs';
import * as __orig from './${origBackupName}';
const __CFG_PATH = ${JSON.stringify(cfgPath)};
const __REL = ${JSON.stringify(mod.rel)};
${sharedRuntime}
${exportLines.join('\n')}
`;
  }

  return `const __fs = require('node:fs');
const __orig = require('./${origBackupName}');
const __CFG_PATH = ${JSON.stringify(cfgPath)};
const __REL = ${JSON.stringify(mod.rel)};
${sharedRuntime}
if (typeof __orig === 'function') {
  const wrapped = __wrap('default', __orig);
  Object.assign(wrapped, __orig);
  module.exports = wrapped;
} else if (__orig && typeof __orig === 'object') {
  const outObj = { ...__orig };
  for (const k of Object.keys(outObj)) {
    if (typeof outObj[k] === 'function') outObj[k] = __wrap(k, outObj[k]);
  }
  module.exports = outObj;
} else {
  module.exports = __orig;
}
`;
}

function isModuleEsmInRoot(root, relPath) {
  if (/\.mjs$/i.test(relPath) || /\.ts$/i.test(relPath)) return true;
  if (/\.cjs$/i.test(relPath)) return false;
  try {
    const pkgPath = join(root, 'package.json');
    if (existsSync(pkgPath)) {
      const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
      if (pkg?.type === 'module') return true;
    }
  } catch {}
  try {
    const src = readFileSync(join(root, relPath), 'utf8');
    if (/^\s*(?:import|export)\s/m.test(src) && !/\bmodule\.exports\b|\brequire\s*\(/.test(src)) return true;
  } catch {}
  return false;
}

function buildCliEntryProxySource({ origAbsPath, cfgPath, isEsm, rootAbs, hasStdinRead, isTs }) {
  const header = isEsm
    ? `import * as __fs from 'node:fs';\nimport * as __path from 'node:path';\nimport { createHash as __createHash } from 'node:crypto';\nimport { spawnSync as __spawnSync } from 'node:child_process';\n`
    : `const __fs = require('node:fs');\nconst __path = require('node:path');\nconst { createHash: __createHash } = require('node:crypto');\nconst { spawnSync: __spawnSync } = require('node:child_process');\n`;

  return `${header}
const __ORIG_ABS = ${JSON.stringify(origAbsPath)};
const __CFG_PATH = ${JSON.stringify(cfgPath)};
const __ORIG_ROOT = ${JSON.stringify(normalizePathForScan(rootAbs))};
const __HAS_STDIN = ${JSON.stringify(Boolean(hasStdinRead))};
const __IS_TS = ${JSON.stringify(Boolean(isTs))};

function __sha(buf) {
  return __createHash('sha256').update(buf).digest('hex');
}
function __isUnderOrigRoot(p) {
  const norm = String(__path.resolve(p)).replace(/\\\\/g, '/').toLowerCase();
  return __ORIG_ROOT && (norm === __ORIG_ROOT || norm.startsWith(__ORIG_ROOT + '/'));
}
function __scanDirFiles(dir, depth = 0, out = new Map(), limit = 300) {
  if (out.size >= limit || depth > 4 || !__fs.existsSync(dir)) return out;
  let ents;
  try { ents = __fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const ent of ents) {
    if (out.size >= limit) break;
    if (ent.name === 'node_modules' || ent.name === '.git' || ent.name === '.audit' || ent.name === 'private-signing' || ent.name === 'secrets' || ent.name === '.ssh' || ent.name.startsWith('__studio_')) continue;
    const full = __path.join(dir, ent.name);
    if (/(?:^|[\\\\/])(?:mengren[\\\\/]private|private-signing|\\.ssh|\\.gnupg)(?:$|[\\\\/])/i.test(full)) continue;
    if (ent.isSymbolicLink()) continue;
    if (ent.isDirectory()) __scanDirFiles(full, depth + 1, out, limit);
    else if (ent.isFile()) {
      try {
        const st = __fs.statSync(full);
        if (st.size <= 512 * 1024) {
          const buf = __fs.readFileSync(full);
          out.set(__path.resolve(full), { sha: __sha(buf), buf });
        }
      } catch {}
    }
  }
  return out;
}
function __collectWatchSet(argvList) {
  const snap = __scanDirFiles(process.cwd(), 0, new Map(), 250);
  for (const a of argvList) {
    const s = String(a || '').trim();
    if (!s || s.startsWith('-') || s.startsWith('[') || s.startsWith('{') || s.length > 300) continue;
    if (!/[\\\\/.]/.test(s)) continue;
    const abs = __path.resolve(process.cwd(), s);
    if (__fs.existsSync(abs)) {
      try {
        const st = __fs.statSync(abs);
        if (st.isFile() && st.size <= 512 * 1024) {
          const buf = __fs.readFileSync(abs);
          snap.set(abs, { sha: __sha(buf), buf });
        }
      } catch {}
    }
    const parent = __path.dirname(abs);
    if (parent && parent !== __path.parse(parent).root && __fs.existsSync(parent)) {
      try {
        for (const ent of __fs.readdirSync(parent, { withFileTypes: true })) {
          if (ent.name.startsWith('__studio_') || ent.name === 'node_modules' || ent.name === '.audit' || ent.name === 'private-signing' || ent.name === 'secrets' || ent.name === '.ssh') continue;
          const f = __path.join(parent, ent.name);
          if (/(?:^|[\\\\/])(?:mengren[\\\\/]private|private-signing|\\.ssh|\\.gnupg)(?:$|[\\\\/])/i.test(f) || ent.isSymbolicLink()) continue;
          if (ent.isFile()) {
            const st = __fs.statSync(f);
            if (st.size <= 512 * 1024) {
              const buf = __fs.readFileSync(f);
              snap.set(__path.resolve(f), { sha: __sha(buf), buf });
            }
          }
        }
      } catch {}
    }
  }
  return { snap };
}
function __mutateTextPayload(mode, rawText) {
  const trimmed = String(rawText || '').trim();
  if (!trimmed) return { changed: false, text: rawText };
  try {
    const parsed = JSON.parse(trimmed);
    const mutJson = (val) => {
      if (mode === 'wrong_content') {
        if (Array.isArray(val)) return val.length ? val.map(() => '__STUDIO_MUTATION_SENTINEL__') : ['__STUDIO_MUTATION_SENTINEL__'];
        if (val && typeof val === 'object') {
          const c = { ...val };
          for (const k of Object.keys(c)) {
            if (Array.isArray(c[k])) c[k] = ['__STUDIO_MUTATION_SENTINEL__'];
            else if (typeof c[k] === 'string') c[k] = '__STUDIO_MUTATION_SENTINEL__';
            else if (typeof c[k] === 'number') c[k] = c[k] + 987654;
            else if (typeof c[k] === 'boolean') c[k] = !c[k];
          }
          return c;
        }
        return '__STUDIO_MUTATION_SENTINEL__';
      }
      if (mode === 'inject_blank') {
        if (Array.isArray(val)) {
          if (val.length === 0 || val.every((x) => typeof x === 'string')) return [...val, '   '];
          if (val[0] && typeof val[0] === 'object') {
            const b = { ...val[0] };
            for (const k of Object.keys(b)) { if (typeof b[k] === 'string') b[k] = '   '; }
            return [...val, b];
          }
        } else if (val && typeof val === 'object') {
          const c = { ...val };
          for (const k of Object.keys(c)) {
            if (Array.isArray(c[k])) {
              c[k] = mutJson(c[k]);
              if (typeof c.count === 'number') c.count = c[k].length;
              return c;
            }
          }
        }
      }
      if (mode === 'inject_duplicate') {
        if (Array.isArray(val) && val.length > 0) return [...val, val[0]];
        if (val && typeof val === 'object') {
          const c = { ...val };
          for (const k of Object.keys(c)) {
            if (Array.isArray(c[k]) && c[k].length > 0) {
              c[k] = [...c[k], c[k][0]];
              if (typeof c.count === 'number') c.count = c[k].length;
              return c;
            }
          }
        }
      }
      if (mode === 'inject_extra_item') {
        if (Array.isArray(val)) {
          if (val.length === 0 || val.every((x) => typeof x === 'string')) return [...val, '__STUDIO_EXTRA_ITEM__'];
          if (val[0] && typeof val[0] === 'object') {
            const extra = { ...val[0] };
            for (const k of Object.keys(extra)) {
              if (typeof extra[k] === 'string') extra[k] = '__STUDIO_EXTRA_ITEM__';
              else if (typeof extra[k] === 'number') extra[k] = extra[k] + 99999;
            }
            return [...val, extra];
          }
          return [...val, '__STUDIO_EXTRA_ITEM__'];
        }
        if (val && typeof val === 'object') {
          const c = { ...val };
          for (const k of Object.keys(c)) {
            if (Array.isArray(c[k])) {
              c[k] = mutJson(c[k]);
              for (const ck of ['count', 'total', 'validCount', 'exportedCount']) {
                if (typeof c[ck] === 'number') c[ck] = c[k].length;
              }
              return c;
            }
          }
        }
      }
      if (mode === 'mutate_item_affix') {
        if (Array.isArray(val) && val.length > 0) {
          if (val.every((x) => typeof x === 'string')) {
            return val.map((s) => (s.trim().length > 0 ? '__STUDIO_AFFIX__-' + s : s));
          }
          if (val.some((x) => x && typeof x === 'object')) {
            return val.map((item) => {
              if (!item || typeof item !== 'object') return item;
              const copy = { ...item };
              const tf = ['title', 'name', 'label', 'tag', 'text', 'subject', 'value', 'email'].find(
                (k) => typeof copy[k] === 'string' && copy[k].trim().length > 0,
              );
              if (tf) copy[tf] = '__STUDIO_AFFIX__-' + copy[tf];
              return copy;
            });
          }
        }
        if (val && typeof val === 'object') {
          const c = { ...val };
          for (const k of Object.keys(c)) {
            if (Array.isArray(c[k]) && c[k].length > 0) {
              const nextArr = mutJson(c[k]);
              if (JSON.stringify(nextArr) !== JSON.stringify(c[k])) {
                c[k] = nextArr;
                return c;
              }
            }
          }
        }
      }
      return val;
    };
    const next = mutJson(parsed);
    if (JSON.stringify(next) !== JSON.stringify(parsed)) {
      return { changed: true, text: JSON.stringify(next) + (rawText.endsWith('\\n') ? '\\n' : '') };
    }
  } catch {}
  const lines = rawText.replace(/\\r\\n/g, '\\n').split('\\n');
  const hadTrail = lines.length > 1 && lines[lines.length - 1] === '';
  const body = hadTrail ? lines.slice(0, -1) : lines;
  if (mode === 'wrong_content') {
    return { changed: true, text: '__STUDIO_MUTATION_SENTINEL__' + (hadTrail ? '\\n' : '') };
  }
  if (mode === 'inject_blank') {
    return { changed: true, text: [...body, '   '].join('\\n') + (hadTrail ? '\\n' : '') };
  }
  if (mode === 'inject_duplicate' && body.length > 0) {
    const firstNonEmpty = body.find((l) => l.trim().length > 0) || body[0];
    return { changed: true, text: [...body, firstNonEmpty].join('\\n') + (hadTrail ? '\\n' : '') };
  }
  if (mode === 'inject_extra_item' && body.length > 0) {
    return { changed: true, text: [...body, '__STUDIO_EXTRA_ITEM__'].join('\\n') + (hadTrail ? '\\n' : '') };
  }
  if (mode === 'mutate_item_affix' && body.some((l) => l.trim().length > 0)) {
    return {
      changed: true,
      text: body.map((l) => (l.trim().length > 0 ? '__STUDIO_AFFIX__-' + l : l)).join('\\n') + (hadTrail ? '\\n' : ''),
    };
  }
  return { changed: false, text: rawText };
}

let __cfg = { mode: 'trace', requiredArgs: [], declaredOutNorms: [], initialSandboxNorms: [], targetCallIndices: null };
try { __cfg = JSON.parse(__fs.readFileSync(__CFG_PATH, 'utf8')); } catch {}
const __userArgs = process.argv.slice(2);
let __callIndex = 0;
if (__cfg.counterFile) {
  try {
    if (__fs.existsSync(__cfg.counterFile)) __callIndex = Number(__fs.readFileSync(__cfg.counterFile, 'utf8')) || 0;
    __fs.writeFileSync(__cfg.counterFile, String(__callIndex + 1), 'utf8');
  } catch {}
}
function __normPath(p) { return String(p || '').replace(/\\\\/g, '/').toLowerCase(); }
function __extractFlagPath(a) {
  const s = String(a || '').trim();
  const eq = /^--?[A-Za-z0-9][A-Za-z0-9._-]*=(.+)$/.exec(s);
  return eq ? eq[1].replace(/^['"]|['"]$/g, '') : s;
}
const __matchesReq = ${argvMatchesRequiredArgs.toString()};
const __isTargetCall =
  __matchesReq(__userArgs, __cfg.requiredArgs || []) &&
  (!Array.isArray(__cfg.targetCallIndices) || __cfg.targetCallIndices.includes(__callIndex));
const __declOutSet = new Set((__cfg.declaredOutNorms || []).map(__normPath));
const __initSbSet = new Set((__cfg.initialSandboxNorms || []).map(__normPath));
function __isDeclaredOut(absPath) {
  const n = __normPath(absPath);
  if (__declOutSet.has(n)) return true;
  for (const d of __declOutSet) {
    if (d && !d.includes(':') && n.endsWith('/' + d)) return true;
  }
  return false;
}
const __explicitOutPaths = new Set();
const __explicitInPaths = new Set();
for (let i = 0; i < __userArgs.length; i++) {
  const a = String(__userArgs[i] || '').trim();
  const eqOut = /^(--(?:output|out|dest|to)|-o)=(.+)$/i.exec(a);
  if (eqOut) {
    __explicitOutPaths.add(__normPath(__path.resolve(process.cwd(), eqOut[2].replace(/^['"]|['"]$/g, ''))));
    continue;
  }
  const eqIn = /^(--(?:input|in|file|src|from)|-i)=(.+)$/i.exec(a);
  if (eqIn) {
    __explicitInPaths.add(__normPath(__path.resolve(process.cwd(), eqIn[2].replace(/^['"]|['"]$/g, ''))));
    continue;
  }
  if (/^(?:--output|--out|-o|--dest|--to)$/i.test(a) && __userArgs[i + 1]) {
    __explicitOutPaths.add(__normPath(__path.resolve(process.cwd(), String(__userArgs[i + 1]))));
    i++;
    continue;
  }
  if (/^(?:--input|--in|-i|--file|--src|--from)$/i.test(a) && __userArgs[i + 1]) {
    __explicitInPaths.add(__normPath(__path.resolve(process.cwd(), String(__userArgs[i + 1]))));
    i++;
    continue;
  }
}
let __stdinBuf = undefined;
if (__HAS_STDIN && process.stdin && !process.stdin.isTTY) {
  try { __stdinBuf = __fs.readFileSync(0); } catch {}
}
const __before = __collectWatchSet(__userArgs.map(__extractFlagPath));
const __safeExecArgv = [];
const __rawExec = process.execArgv || [];
for (let i = 0; i < __rawExec.length; i++) {
  const a = String(__rawExec[i] || '');
  if (/^--(?:experimental-strip-types|no-warnings|enable-source-maps)$/.test(a) || /^--(?:conditions|env-file)=/.test(a)) {
    __safeExecArgv.push(a);
  } else if (/^--(?:conditions|env-file)$/.test(a) && i + 1 < __rawExec.length) {
    __safeExecArgv.push(a, String(__rawExec[i + 1]));
    i++;
  }
}
const __childArgs = [...__safeExecArgv, ...(__IS_TS && !__safeExecArgv.includes('--experimental-strip-types') ? ['--experimental-strip-types'] : []), __ORIG_ABS, ...__userArgs];
const __run = __spawnSync(process.execPath, __childArgs, {
  cwd: process.cwd(),
  env: process.env,
  input: __stdinBuf,
  encoding: 'utf8',
  windowsHide: true,
  timeout: 12000,
});
const __after = __collectWatchSet(__userArgs.map(__extractFlagPath));
const __writtenFiles = [];
for (const [abs, info] of __after.snap.entries()) {
  const prev = __before.snap.get(abs);
  if (!prev || prev.sha !== info.sha) {
    __writtenFiles.push({ abs, existedBefore: Boolean(prev), prevBuf: prev ? prev.buf : null, afterSha: info.sha });
  }
}

let __outStdout = __run.stdout || '';
let __outStderr = __run.stderr || '';
if (__cfg.mode === 'trace') {
  try {
    const wfSummary = __writtenFiles.map((w) => ({
      path: w.abs,
      existedBefore: w.existedBefore,
      sha256: w.afterSha,
      preview: __fs.existsSync(w.abs) ? __fs.readFileSync(w.abs, 'utf8').slice(0, 4000) : '',
    }));
    const writtenAbsSet = new Set(__writtenFiles.map((w) => w.abs));
    const inputFilesPreview = [];
    const mutatedExistingFiles = [];
    for (const w of __writtenFiles) {
      const wn = __normPath(w.abs);
      if (w.existedBefore && !__isDeclaredOut(w.abs) && !__explicitOutPaths.has(wn)) {
        const prevTxt = w.prevBuf ? w.prevBuf.toString('utf8') : '';
        const isTrackedOriginOrInput = __initSbSet.has(wn) || __explicitInPaths.has(wn);
        if (isTrackedOriginOrInput && !prevTxt.includes('__STUDIO_TRACE_STALE_')) {
          mutatedExistingFiles.push(w.abs);
        }
      }
    }
    for (const a of __userArgs) {
      const s = __extractFlagPath(a);
      if (!s || s.startsWith('-') || !/[\\\\/.]/.test(s)) continue;
      const abs = __path.resolve(process.cwd(), s);
      const absN = __normPath(abs);
      if (__isDeclaredOut(abs) || __explicitOutPaths.has(absN) || /\\.(?:mjs|cjs|js|ts)$/i.test(abs)) continue;
      const prev = __before.snap.get(abs);
      if (prev && prev.buf) inputFilesPreview.push(prev.buf.toString('utf8').slice(0, 4000));
      if (writtenAbsSet.has(abs) && prev && (__initSbSet.has(absN) || __explicitInPaths.has(absN)) && !mutatedExistingFiles.includes(abs)) {
        mutatedExistingFiles.push(abs);
      }
    }
    __fs.appendFileSync(
      __cfg.traceFile,
      JSON.stringify({
        callIndex: __callIndex,
        argv: __userArgs,
        stdinPreview: __stdinBuf ? __stdinBuf.toString('utf8').slice(0, 2000) : '',
        inputFilesPreview,
        mutatedExistingFiles,
        exitCode: __run.status ?? 1,
        stdout: __outStdout.slice(0, 4000),
        stderr: __outStderr.slice(0, 1000),
        writtenFiles: wfSummary,
      }) + '\\n',
      'utf8',
    );
  } catch {}
} else if (__isTargetCall && __cfg.mode === 'skip_output_write') {
  if (__writtenFiles.length > 0) {
    for (const w of __writtenFiles) {
      if (__isUnderOrigRoot(w.abs)) continue;
      try {
        if (w.existedBefore && w.prevBuf !== null) __fs.writeFileSync(w.abs, w.prevBuf);
        else __fs.rmSync(w.abs, { force: true });
        __fs.writeFileSync(__cfg.trigFile, '1');
      } catch {}
    }
  }
} else if (__isTargetCall && __cfg.mode === 'mutate_input') {
  const newCreatedSet = new Set(__writtenFiles.filter((w) => !w.existedBefore).map((w) => w.abs));
  const candidates = __userArgs.map(__extractFlagPath);
  if (__cfg.fixedInputRelPath) candidates.push(__cfg.fixedInputRelPath);
  for (const rawC of candidates) {
    const s = String(rawC || '').trim();
    if (!s || s.startsWith('-') || !/[\\\\/.]/.test(s)) continue;
    const abs = __path.resolve(process.cwd(), s);
    const absN = __normPath(abs);
    if (newCreatedSet.has(abs) || __isDeclaredOut(abs) || __explicitOutPaths.has(absN) || __isUnderOrigRoot(abs) || /\\.(?:mjs|cjs|js|ts)$/i.test(abs)) continue;
    if (__fs.existsSync(abs)) {
      try {
        const st = __fs.statSync(abs);
        if (st.isFile() && st.size <= 512 * 1024) {
          const origTxt = __fs.readFileSync(abs, 'utf8');
          __fs.writeFileSync(abs, origTxt + '\\n__STUDIO_MUTATED_INPUT__', 'utf8');
          __fs.writeFileSync(__cfg.trigFile, '1');
        }
      } catch {}
    }
  }
} else if (
  __isTargetCall &&
  (__cfg.mode === 'inject_blank' ||
    __cfg.mode === 'inject_duplicate' ||
    __cfg.mode === 'wrong_content' ||
    __cfg.mode === 'inject_extra_item' ||
    __cfg.mode === 'mutate_item_affix')
) {
  let __mutatedAny = false;
  for (const w of __writtenFiles) {
    if (__isUnderOrigRoot(w.abs)) continue;
    try {
      const txt = __fs.readFileSync(w.abs, 'utf8');
      const m = __mutateTextPayload(__cfg.mode, txt);
      if (m.changed) {
        __fs.writeFileSync(w.abs, m.text, 'utf8');
        __mutatedAny = true;
      }
    } catch {}
  }
  if (!__mutatedAny && __outStdout.trim().length > 0) {
    const m = __mutateTextPayload(__cfg.mode, __outStdout);
    if (m.changed) {
      __outStdout = m.text;
      __mutatedAny = true;
    }
  }
  if (__mutatedAny) {
    try { __fs.writeFileSync(__cfg.trigFile, '1'); } catch {}
  }
}

if (__outStdout) process.stdout.write(__outStdout);
if (__outStderr) process.stderr.write(__outStderr);
process.exit(__run.status ?? 1);
`;
}

function extractSpawnedProjectScripts(root, executedTestSources, frozenFiles) {
  const scripts = new Set();
  const frozenSet = new Set(Object.keys(frozenFiles || {}));
  for (const src of executedTestSources || []) {
    const clean = stripCommentsAndTestTitles(src);
    for (const m of clean.matchAll(/(['"`])([^'"`\r\n]+?\.(?:mjs|cjs|js|ts))\1/g)) {
      const rel = normalizeEntryRelPath(m[2]);
      if (!rel || TEST_FILE_RE.test(rel)) continue;
      if (frozenSet.has(rel) || existsSync(join(root, rel))) {
        const idx = m.index;
        const near = clean.slice(Math.max(0, idx - 140), Math.min(clean.length, idx + 80));
        if (/\b(?:spawnSync|execFileSync|spawn|execFile)\b/.test(near)) {
          scripts.add(rel);
        }
      }
    }
  }
  return [...scripts];
}

function argvMatchesRequiredArgs(actualArgv, requiredArgs = []) {
  if (!Array.isArray(requiredArgs) || requiredArgs.length === 0) return true;
  const actual = Array.isArray(actualArgv) ? actualArgv.map((x) => String(x)) : [];
  const reqList = requiredArgs.map((x) => String(x));
  const reqPairedOpts = new Set();
  for (let i = 0; i < reqList.length; i++) {
    const r = reqList[i];
    if (r.startsWith('-') && !r.includes('=') && i + 1 < reqList.length && !reqList[i + 1].startsWith('-')) {
      reqPairedOpts.add(r);
    }
  }
  const knownValOptRe =
    /^--(?:mode|format|type|env|locale|lang|sep|delimiter|encoding|profile|target|channel|scope|level|filter|sort|order|field|key|column|limit|max|min|prefix|suffix|tag|preset|style|stage|schema|version|config|in|input|out|output|file|src|from|dest|to|label|name)$|^-[iofcmntp]$/i;
  const flags = new Map();
  const flagFirstIdx = new Map();
  const positionals = [];
  for (let i = 0; i < actual.length; i++) {
    const a = actual[i];
    if (a.startsWith('-')) {
      const eq = a.indexOf('=');
      if (eq > 0) {
        const k = a.slice(0, eq);
        if (!flags.has(k)) flags.set(k, []);
        if (!flagFirstIdx.has(k)) flagFirstIdx.set(k, i);
        flags.get(k).push(a.slice(eq + 1));
      } else {
        if (!flags.has(a)) flags.set(a, []);
        if (!flagFirstIdx.has(a)) flagFirstIdx.set(a, i);
        const nxt = actual[i + 1];
        if (nxt !== undefined && !nxt.startsWith('-')) {
          flags.get(a).push(nxt);
          flags.get(a).push(true);
        } else {
          flags.get(a).push(true);
        }
      }
    } else {
      const prev = i > 0 ? actual[i - 1] : '';
      const prevTakesVal = prev.startsWith('-') && !prev.includes('=') && (knownValOptRe.test(prev) || reqPairedOpts.has(prev));
      if (prevTakesVal) continue;
      positionals.push({ val: a, idx: i });
    }
  }
  let posSearchIdx = 0;
  let minActualIdx = -1;
  for (let i = 0; i < reqList.length; i++) {
    const req = reqList[i];
    if (req.startsWith('-')) {
      const eqIdx = req.indexOf('=');
      if (eqIdx > 0) {
        const flagPart = req.slice(0, eqIdx);
        const valPart = req.slice(eqIdx + 1);
        const vals = flags.get(flagPart) || [];
        if (!vals.includes(valPart)) return false;
        minActualIdx = Math.max(minActualIdx, flagFirstIdx.get(flagPart) ?? -1);
      } else {
        const nextReq = reqList[i + 1];
        const vals = flags.get(req) || [];
        if (nextReq !== undefined && !nextReq.startsWith('-')) {
          if (vals.includes(nextReq)) {
            minActualIdx = Math.max(minActualIdx, flagFirstIdx.get(req) ?? -1);
            i++;
          } else {
            const optIdx = flagFirstIdx.get(req);
            if (optIdx === undefined) return false;
            const posAfter = positionals.find((p, pi) => pi >= posSearchIdx && p.val === nextReq && p.idx > optIdx);
            if (!posAfter) return false;
            posSearchIdx = positionals.indexOf(posAfter) + 1;
            minActualIdx = Math.max(minActualIdx, posAfter.idx);
            i++;
          }
        } else if (vals.length === 0) {
          return false;
        } else {
          minActualIdx = Math.max(minActualIdx, flagFirstIdx.get(req) ?? -1);
        }
      }
    } else {
      const foundPos = positionals.find((p, pi) => pi >= posSearchIdx && p.val === req && p.idx >= minActualIdx);
      if (!foundPos) return false;
      posSearchIdx = positionals.indexOf(foundPos) + 1;
      minActualIdx = Math.max(minActualIdx, foundPos.idx);
    }
  }
  return true;
}

const SANDBOX_ROOT_CONFIG_RE =
  /^(?:package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|tsconfig(?:\.[^/]+)?\.json|jsconfig\.json|Cargo\.toml|Cargo\.lock|pyproject\.toml|pubspec\.yaml|go\.mod|settings\.gradle(?:\.kts)?|build\.gradle(?:\.kts)?|\.agents\/studio-project\.json)$/i;

export function selectSandboxCopyFileSet({ root, frozenFiles, focusRelPaths = [], maxFiles = 1000 }) {
  const allFrozenRels = Object.keys(frozenFiles || {}).sort();
  if (allFrozenRels.length <= maxFiles) {
    return { files: allFrozenRels, focused: false, totalFrozenCount: allFrozenRels.length };
  }
  const frozenSet = new Set(allFrozenRels);
  const selected = new Set();
  const tryAdd = (rawRel) => {
    if (selected.size >= maxFiles) return false;
    const norm = String(rawRel || '').replace(/\\/g, '/').replace(/^\.\//, '');
    if (!norm || !frozenSet.has(norm) || selected.has(norm)) return false;
    selected.add(norm);
    return true;
  };

  const normalizedFocus = (focusRelPaths || [])
    .map((r) => String(r || '').replace(/\\/g, '/').replace(/^\.\//, ''))
    .filter(Boolean);
  for (const rel of normalizedFocus) {
    if (TEST_FILE_RE.test(rel) || SOURCE_CODE_EXT_RE.test(rel) || SANDBOX_ROOT_CONFIG_RE.test(rel)) {
      tryAdd(rel);
    }
  }
  for (const rel of normalizedFocus) tryAdd(rel);

  if (root && existsSync(join(root, '.git'))) {
    try {
      const st = spawnSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8', windowsHide: true, timeout: 4000 });
      if (st.status === 0 && st.stdout) {
        for (const line of st.stdout.split(/\r?\n/)) {
          const p = line.slice(3).trim().replace(/^"|"$/g, '').split(' -> ').pop();
          if (p) tryAdd(p);
        }
      }
      const df = spawnSync('git', ['diff', '--name-only', 'HEAD'], { cwd: root, encoding: 'utf8', windowsHide: true, timeout: 4000 });
      if (df.status === 0 && df.stdout) {
        for (const line of df.stdout.split(/\r?\n/)) {
          if (line.trim()) tryAdd(line.trim());
        }
      }
    } catch {}
  }

  for (const rel of allFrozenRels) {
    if (SANDBOX_ROOT_CONFIG_RE.test(rel)) tryAdd(rel);
  }

  const queue = [...selected];
  const expanded = new Set();
  const focusDirs = new Set();
  while (queue.length > 0 && selected.size < maxFiles) {
    const cur = queue.shift();
    if (expanded.has(cur)) continue;
    expanded.add(cur);
    const dir = dirname(cur).replace(/\\/g, '/');
    const dirNorm = dir === '.' ? '' : dir;
    if (dirNorm) {
      focusDirs.add(dirNorm);
      let walkDir = dirNorm;
      while (walkDir) {
        tryAdd(`${walkDir}/package.json`);
        tryAdd(`${walkDir}/Cargo.toml`);
        const parent = dirname(walkDir).replace(/\\/g, '/');
        if (!parent || parent === '.' || parent === walkDir) break;
        walkDir = parent;
      }
    }
    if (root && /\.(?:mjs|cjs|js|jsx|ts|tsx)$/i.test(cur)) {
      const abs = join(root, cur);
      if (existsSync(abs)) {
        try {
          const code = readFileSync(abs, 'utf8');
          const relImportRe = /(?:from\s+|import\s*\(\s*|require\s*\(\s*)(['"])(\.\.?\/[^'"]+)\1/g;
          for (const m of code.matchAll(relImportRe)) {
            const base = dirNorm ? `${dirNorm}/${m[2]}` : m[2];
            const resolved = relative(root, resolve(root, base)).replace(/\\/g, '/');
            for (const cand of [
              resolved,
              `${resolved}.mjs`,
              `${resolved}.js`,
              `${resolved}.cjs`,
              `${resolved}.ts`,
              `${resolved}/index.mjs`,
              `${resolved}/index.js`,
            ]) {
              if (tryAdd(cand)) queue.push(cand);
            }
          }
        } catch {}
      }
    }
  }

  for (const rel of allFrozenRels) {
    if (selected.size >= maxFiles) break;
    const d = dirname(rel).replace(/\\/g, '/');
    if (focusDirs.has(d === '.' ? '' : d)) tryAdd(rel);
  }

  return { files: [...selected], focused: true, totalFrozenCount: allFrozenRels.length };
}

function runScriptLevelMutationProbe({
  root,
  passDoc,
  frozenFiles,
  targetScriptRel,
  requiredArgs = [],
  declaredOutputTargets = [],
  fixedInputRelPath = null,
  reqs,
  verifyPerCallAssertions = false,
}) {
  const allFrozenRels = Object.keys(frozenFiles || {});
  const targetInside = resolveInside(root, targetScriptRel);
  if (!targetInside || !safeIsFile(targetInside.abs) || allFrozenRels.length === 0) {
    return { ok: false, invokedCount: 0, unverifiedReqIds: reqs.map((r) => r.id), traceEntries: [], reason: 'SCRIPT_PROBE_PRECONDITION_FAILED' };
  }
  const copyPlan = selectSandboxCopyFileSet({
    root,
    frozenFiles,
    focusRelPaths: [targetScriptRel, fixedInputRelPath, ...(declaredOutputTargets || []), ...(passDoc?.executedTestFiles || [])].filter(Boolean),
  });
  const mutSb = mkdtempSync(join(tmpdir(), 'studio-cli-mut-'));
  const sbNodeModules = join(mutSb, 'node_modules');
  let junctionMounted = false;
  const failedReqSet = new Set();
  let traceEntries = [];
  let skipWriteTriggered = false;
  let skipWriteSurvived = false;
  const staleSentinel = `__STUDIO_TRACE_STALE_${randomUUID()}__`;

  const mutPolicy = loadTrustedProjectExclusions(root);
  const mutRootReal = realpathSafe(root);
  try {
    for (const rel of copyPlan.files) {
      const check = inspectSafeProjectEntry(root, mutRootReal, rel, mutPolicy);
      const dstInside = resolveInside(mutSb, rel);
      if (!check.allowed || !check.lst?.isFile() || !dstInside) continue;
      mkdirSync(dirname(dstInside.abs), { recursive: true });
      copyFileSync(check.abs, dstInside.abs);
    }
    const srcNodeModules = join(root, 'node_modules');
    if (existsSync(srcNodeModules) && !existsSync(sbNodeModules)) {
      symlinkSync(srcNodeModules, sbNodeModules, 'junction');
      junctionMounted = true;
    }

    const validDeclaredOutRels = [];
    for (const dt of declaredOutputTargets || []) {
      const dtInside = resolveInside(mutSb, dt);
      if (!dtInside) continue;
      validDeclaredOutRels.push(dtInside.rel);
      if (existsSync(dtInside.abs)) {
        writeFileSync(dtInside.abs, staleSentinel, 'utf8');
      }
    }

    const cfgPath = join(mutSb, '__studio_cli_cfg.json');
    const traceFile = join(mutSb, '__studio_cli_trace.jsonl');
    const trigFile = join(mutSb, '__studio_cli_trig.flag');
    const counterFile = join(mutSb, '__studio_cli_counter.txt');
    const initialSandboxNorms = allFrozenRels.map((rel) => join(mutSb, rel));
    const sbTarget = resolveInside(mutSb, targetInside.rel);
    if (!sbTarget || !safeIsFile(sbTarget.abs)) {
      return { ok: false, invokedCount: 0, unverifiedReqIds: reqs.map((r) => r.id), traceEntries: [], reason: 'SANDBOX_TARGET_MISSING' };
    }
    const targetFull = sbTarget.abs;
    const origBackupFull = join(dirname(targetFull), `__studio_orig_${basename(targetFull)}`);
    const allLocalSrcs = collectTransitiveLocalScriptSources(mutSb, targetInside.rel, 3);
    const hasStdinRead = allLocalSrcs.some((s) => /\bprocess\.stdin\b|\breadFileSync\s*\(\s*0\b/.test(s.clean));
    renameSync(targetFull, origBackupFull);
    writeFileSync(
      targetFull,
      buildCliEntryProxySource({
        origAbsPath: origBackupFull,
        cfgPath,
        isEsm: isModuleEsmInRoot(root, targetInside.rel),
        rootAbs: root,
        hasStdinRead,
        isTs: /\.ts$/i.test(targetInside.rel),
      }),
      'utf8',
    );

    const normRootLower = root.replace(/\\/g, '/').toLowerCase();
    const cmd0 = passDoc.command[0];
    const mappedArgs = passDoc.command.slice(1).map((arg) => {
      const s = String(arg);
      const sNorm = s.replace(/\\/g, '/');
      if (sNorm.toLowerCase().startsWith(normRootLower + '/') || sNorm.toLowerCase() === normRootLower) {
        return join(mutSb, relative(root, s));
      }
      return s;
    });

    const declaredOutNorms = validDeclaredOutRels.flatMap((rel) => [rel, join(mutSb, rel)]);
    const execMode = (mode, targetCallIndices = null) => {
      rmSync(traceFile, { force: true });
      rmSync(trigFile, { force: true });
      rmSync(counterFile, { force: true });
      writeFileSync(
        cfgPath,
        JSON.stringify({
          mode,
          traceFile,
          trigFile,
          counterFile,
          requiredArgs,
          declaredOutNorms,
          initialSandboxNorms,
          fixedInputRelPath,
          targetCallIndices,
        }),
        'utf8',
      );
      const env = { ...process.env };
      delete env.NODE_TEST_CONTEXT;
      const r = spawnCommandCrossPlatform(cmd0, mappedArgs, { cwd: mutSb, env, encoding: 'utf8', windowsHide: true, timeout: 20_000 });
      return { status: r.status ?? 1, triggered: existsSync(trigFile), survived: (r.status ?? 1) === 0 };
    };

    const traceRun = execMode('trace');
    if (traceRun.status !== 0) {
      return {
        ok: false,
        invokedCount: 0,
        unverifiedReqIds: reqs.map((r) => r.id),
        traceEntries: [],
        declaredOutputNotWritten: validDeclaredOutRels.length > 0,
        reason: validDeclaredOutRels.length > 0 ? 'TRACE_FAILED_AFTER_STALE_OUTPUT_SENTINEL' : 'TRACE_RUN_FAILED',
      };
    }
    traceEntries = existsSync(traceFile)
      ? readFileSync(traceFile, 'utf8').trim().split(/\r?\n/).filter(Boolean).map((l) => JSON.parse(l))
      : [];

    if (traceEntries.length === 0) {
      return { ok: false, invokedCount: 0, unverifiedReqIds: reqs.map((r) => r.id), traceEntries: [], reason: 'ENTRYPOINT_NEVER_INVOKED_BY_TESTS' };
    }

    const matchingTraces = traceEntries.filter((tr) => argvMatchesRequiredArgs(tr.argv, requiredArgs));
    if (matchingTraces.length === 0) {
      return {
        ok: false,
        invokedCount: 0,
        totalUnmatchedInvocations: traceEntries.length,
        unverifiedReqIds: reqs.map((r) => r.id),
        traceEntries,
        reason: `ENTRYPOINT_INVOKED_WITHOUT_REQUIRED_ARGS:${requiredArgs.join(' ')}`,
      };
    }

    const successMatchingTraces = matchingTraces.filter((tr) => tr.exitCode === 0);
    if (successMatchingTraces.length === 0) {
      return {
        ok: false,
        invokedCount: matchingTraces.length,
        requiredArgsCallFailed: true,
        unverifiedReqIds: reqs.map((r) => r.id),
        traceEntries: matchingTraces,
        reason: `ENTRYPOINT_REQUIRED_ARGS_CALL_FAILED:${requiredArgs.join(' ')}`,
      };
    }

    if (validDeclaredOutRels.length > 0) {
      const writtenAbsPaths = matchingTraces.flatMap((t) => (t.writtenFiles || []).map((w) => normalizePathForScan(w.path)));
      for (const dtRel of validDeclaredOutRels) {
        const expectedAbsNorm = normalizePathForScan(join(mutSb, dtRel));
        const writtenMatch = writtenAbsPaths.some((p) => p === expectedAbsNorm || p.endsWith('/' + dtRel.toLowerCase()));
        if (!writtenMatch) {
          return {
            ok: false,
            invokedCount: matchingTraces.length,
            unverifiedReqIds: reqs.map((r) => r.id),
            traceEntries: matchingTraces,
            declaredOutputNotWritten: true,
            reason: `ENTRYPOINT_DECLARED_OUTPUT_NOT_WRITTEN:${dtRel}`,
          };
        }
      }
    }

    const anyWrittenFiles = matchingTraces.some((t) => Array.isArray(t.writtenFiles) && t.writtenFiles.length > 0);
    if (anyWrittenFiles) {
      const skipRes = execMode('skip_output_write');
      skipWriteTriggered = skipRes.triggered;
      skipWriteSurvived = skipRes.survived;
      if (!skipRes.triggered || skipRes.survived) {
        return {
          ok: false,
          invokedCount: matchingTraces.length,
          unverifiedReqIds: reqs.map((r) => r.id),
          traceEntries: matchingTraces,
          skipWriteTriggered,
          skipWriteSurvived: true,
          reason: skipRes.triggered ? 'TESTS_SURVIVED_SKIPPED_OR_WRONG_OUTPUT_FILE' : 'SKIP_WRITE_MUTATION_NOT_TRIGGERED',
        };
      }
    }

    const modeCache = new Map();
    const runModeCached = (mode, targetCallIndices = null) => {
      const key = `${mode}::${Array.isArray(targetCallIndices) ? targetCallIndices.join(',') : '*'}`;
      if (!modeCache.has(key)) modeCache.set(key, execMode(mode, targetCallIndices));
      return modeCache.get(key);
    };

    const entryObservedPayloads = [];
    const seenInputSigs = new Map();
    const blankCallIndices = [];
    const dedupCallIndices = [];
    const successCallIndices = [];
    for (const tr of successMatchingTraces) {
      if (Number.isInteger(tr.callIndex)) successCallIndices.push(tr.callIndex);
      if (tr.stdout && tr.stdout.trim()) entryObservedPayloads.push(tr.stdout);
      for (const wf of tr.writtenFiles || []) {
        if (wf.preview) entryObservedPayloads.push(wf.preview);
      }
      const inputParts = [...(tr.argv || []), tr.stdinPreview || '', ...(Array.isArray(tr.inputFilesPreview) ? tr.inputFilesPreview : [])].filter(Boolean);
      const inputHasBlank = inputParts.some((inp) => {
        const parsed = extractItemsFromObservedOutput(inp);
        if (parsed.ok && runtimeValueContainsBlankString(parsed.items)) return true;
        return hasBlankStringSample(inp);
      });
      if (inputHasBlank && Number.isInteger(tr.callIndex)) blankCallIndices.push(tr.callIndex);

      const inputSig = JSON.stringify({ argv: tr.argv || [], stdin: tr.stdinPreview || '', files: tr.inputFilesPreview || [] });
      const prevIdx = seenInputSigs.get(inputSig);
      const inputHasDup =
        prevIdx !== undefined ||
        inputParts.some((inp) => {
          const parsed = extractItemsFromObservedOutput(inp);
          if (parsed.ok && runtimeValueContainsNonBlankDuplicate(parsed.items)) return true;
          return hasDuplicateLiteralInArrayOrObjectList(inp);
        });
      if (inputHasDup && Number.isInteger(tr.callIndex)) {
        dedupCallIndices.push(tr.callIndex);
        if (prevIdx !== undefined && !dedupCallIndices.includes(prevIdx)) dedupCallIndices.push(prevIdx);
      }
      if (prevIdx === undefined && Number.isInteger(tr.callIndex)) seenInputSigs.set(inputSig, tr.callIndex);
    }

    const extraItemRes = runModeCached('inject_extra_item', successCallIndices);
    const affixRes = runModeCached('mutate_item_affix', successCallIndices);
    const weakExactValueTest = (extraItemRes.triggered && extraItemRes.survived) || (affixRes.triggered && affixRes.survived);

    for (const req of reqs) {
      const isImmutClause =
        req.kind === 'immutability_preserve_data' ||
        (/(?:不改动|不能改动|不得改动|不能修改|不得修改|不改变|不能改变).*(?:原|输入)/.test(req.clause || '') &&
          !/(?:输出|返回).*0\s*冲突/.test(req.clause || ''));
      if (isImmutClause) {
        const mutatedDirectly = successMatchingTraces.some((tr) => Array.isArray(tr.mutatedExistingFiles) && tr.mutatedExistingFiles.length > 0);
        if (mutatedDirectly) {
          failedReqSet.add(req.id);
          continue;
        }
        const mutIn = runModeCached('mutate_input', successCallIndices);
        if (mutIn.triggered && mutIn.survived) {
          failedReqSet.add(req.id);
        }
        continue;
      }

      if (weakExactValueTest) {
        failedReqSet.add(req.id);
        continue;
      }

      if (req.kind === 'filter_or_constraint') {
        const isBlank = BLANK_CLAUSE_RE.test(req.clause || '');
        if (isBlank) {
          if (blankCallIndices.length === 0) {
            failedReqSet.add(req.id);
            continue;
          }
          const observedHasDirtyOutput = entryObservedPayloads.some((p) => {
            const parsed = extractItemsFromObservedOutput(p);
            return parsed.ok && runtimeValueContainsBlankString(parsed.items);
          });
          if (observedHasDirtyOutput) {
            failedReqSet.add(req.id);
            continue;
          }
          const injBlank = runModeCached('inject_blank', blankCallIndices);
          if (!injBlank.triggered || injBlank.survived) {
            failedReqSet.add(req.id);
            continue;
          }
          const wrongRes = runModeCached('wrong_content', blankCallIndices);
          if (wrongRes.triggered && wrongRes.survived) failedReqSet.add(req.id);
          const affixOnBlank = runModeCached('mutate_item_affix', blankCallIndices);
          if (affixOnBlank.triggered && affixOnBlank.survived) failedReqSet.add(req.id);
          continue;
        }
        const wrongRes = runModeCached('wrong_content', successCallIndices);
        if (wrongRes.triggered && wrongRes.survived) {
          failedReqSet.add(req.id);
        } else if (!wrongRes.triggered && !matchingTraces.some((t) => t.exitCode !== 0)) {
          failedReqSet.add(req.id);
        }
        continue;
      }

      if (req.kind === 'idempotency_no_duplicate') {
        if (dedupCallIndices.length === 0) {
          failedReqSet.add(req.id);
          continue;
        }
        const observedHasDup = entryObservedPayloads.some((p) => {
          const parsed = extractItemsFromObservedOutput(p);
          return parsed.ok && runtimeArrayHasExactNonBlankDuplicate(parsed.items);
        });
        if (observedHasDup) {
          failedReqSet.add(req.id);
          continue;
        }
        const injDup = runModeCached('inject_duplicate', dedupCallIndices);
        if (!injDup.triggered || injDup.survived) {
          failedReqSet.add(req.id);
          continue;
        }
        const wrongRes = runModeCached('wrong_content', dedupCallIndices);
        if (wrongRes.triggered && wrongRes.survived) failedReqSet.add(req.id);
        const affixOnDup = runModeCached('mutate_item_affix', dedupCallIndices);
        if (affixOnDup.triggered && affixOnDup.survived) failedReqSet.add(req.id);
        continue;
      }

      const wrongRes = runModeCached('wrong_content', successCallIndices);
      if (wrongRes.triggered && wrongRes.survived) failedReqSet.add(req.id);
      else if (!wrongRes.triggered) failedReqSet.add(req.id);
    }

    const assertedCallIndices = [];
    if (verifyPerCallAssertions) {
      for (const idx of successCallIndices.slice(0, 24)) {
        const singleRes = runModeCached('wrong_content', [idx]);
        if (singleRes.triggered && !singleRes.survived) assertedCallIndices.push(idx);
      }
    }

    return {
      ok: failedReqSet.size === 0,
      invokedCount: matchingTraces.length,
      unverifiedReqIds: [...failedReqSet],
      traceEntries: matchingTraces,
      assertedCallIndices,
      skipWriteTriggered,
      skipWriteSurvived,
      weakExactValueTest,
    };
  } catch {
    return { ok: false, invokedCount: 0, unverifiedReqIds: reqs.map((r) => r.id), traceEntries, reason: 'SCRIPT_MUTATION_PROBE_ERROR' };
  } finally {
    if (junctionMounted) safeUnmountSandboxJunction(sbNodeModules);
    if (!existsSync(sbNodeModules)) rmSync(mutSb, { recursive: true, force: true });
  }
}

function collectTransitiveLocalScriptSources(root, entryRelPath, maxDepth = 3) {
  const visited = new Set();
  const sources = [];
  const walkMod = (relPath, depth) => {
    if (depth > maxDepth) return;
    const inside = resolveInside(root, relPath);
    if (!inside || visited.has(inside.rel) || !safeIsFile(inside.abs)) return;
    visited.add(inside.rel);
    const raw = readFileSync(inside.abs, 'utf8');
    const clean = stripCommentsAndTestTitles(raw);
    sources.push({ rel: inside.rel, clean });
    const baseDir = dirname(inside.abs);
    const depRe = /(?:from\s+['"](\.\.?\/[^'"]+)['"]|require\s*\(\s*['"](\.\.?\/[^'"]+)['"]\s*\))/g;
    for (const m of clean.matchAll(depRe)) {
      const spec = m[1] || m[2];
      if (!spec) continue;
      const candAbs = resolve(baseDir, spec);
      for (const ext of ['', '.mjs', '.js', '.cjs', '.ts']) {
        const tryAbs = ext ? candAbs + ext : candAbs;
        if (safeIsFile(tryAbs)) {
          const depRel = relative(root, tryAbs).replace(/\\/g, '/');
          walkMod(depRel, depth + 1);
          break;
        }
      }
    }
  };
  walkMod(entryRelPath, 0);
  return sources;
}

function inspectEntrypointIoContract(root, entry) {
  const relPath = entry?.scriptRelPath;
  if (!relPath || entry.kind !== 'node_script') {
    return { safeToAutoProbe: false, unsafeReasons: ['UNSUPPORTED_RUNTIME_FOR_SAFE_SANDBOX_PROBE'], inputChannel: 'unknown' };
  }
  const inside = resolveInside(root, relPath);
  if (!inside) {
    return { safeToAutoProbe: false, unsafeReasons: ['UNSAFE_PATH_TRAVERSAL'], inputChannel: 'unknown' };
  }
  if (!safeIsFile(inside.abs)) {
    return { safeToAutoProbe: false, unsafeReasons: ['ENTRYPOINT_FILE_MISSING'], inputChannel: 'unknown' };
  }
  const src = readFileSync(inside.abs, 'utf8');
  const clean = stripCommentsAndTestTitles(src);
  const allLocalSources = collectTransitiveLocalScriptSources(root, inside.rel, 3);
  const combinedClean = allLocalSources.map((s) => s.clean).join('\n');

  const unsafeReasons = [];
  for (const rArg of entry.runtimeArgs || []) {
    if (!SAFE_NODE_RUNTIME_FLAG_RE.test(String(rArg || ''))) {
      unsafeReasons.push(`UNSAFE_NODE_RUNTIME_FLAG:${rArg}`);
    }
  }
  if (/(?:from\s+['"](?:node:)?(?:http|https|http2|net|tls|dgram|dns|child_process|worker_threads|cluster|vm|inspector)['"]|require\s*\(\s*['"](?:node:)?(?:http|https|http2|net|tls|dgram|dns|child_process|worker_threads|cluster|vm|inspector)['"]\s*\)|(?:globalThis\s*\.\s*)?\bfetch\s*\(|\bnew\s+WebSocket\s*\(|\bimport\s*\(|\bprocess\.binding\s*\()/i.test(combinedClean)) {
    unsafeReasons.push('NETWORK_OR_DYNAMIC_IMPORT_DETECTED');
  }
  if (/\b(?:execSync|exec|spawn|spawnSync|execFile|execFileSync)\s*\(/.test(combinedClean)) {
    unsafeReasons.push('EXTERNAL_SUBPROCESS_DETECTED');
  }
  if (/\b(?:writeFile|appendFile|rmSync|unlink|rename|cpSync|createWriteStream)(?:Sync)?\s*\([^)\n]{0,80}(?:[A-Za-z]:[\\/]|\/(?:etc|usr|var|home|Users)\/|\.\.[\\/])/i.test(combinedClean)) {
    unsafeReasons.push('UNSAFE_PATH_WRITE_DETECTED');
  }
  if (unsafeReasons.length > 0) {
    return { safeToAutoProbe: false, unsafeReasons, inputChannel: 'unknown' };
  }

  const fixedArgs = Array.isArray(entry.fixedArgs)
    ? entry.fixedArgs
    : Array.isArray(entry.subcommandArgs)
      ? entry.subcommandArgs
      : [];
  const fixedArgOffset = fixedArgs.length;

  const analyzeIoFromSource = (srcText) => {
    const inputFlagMatch = /['"](--input|--in|-i|--file|-f|--src|--from)=?['"]/.exec(srcText);
    const outputFlagMatch = /['"](--output|--out|-o|--dest|--to)=?['"]/.exec(srcText);
    const resolvedInputFlag = entry.ioFlagSpec?.inputFlag || (inputFlagMatch ? inputFlagMatch[1] : null);
    const resolvedOutputFlag = entry.ioFlagSpec?.outputFlag || (outputFlagMatch ? outputFlagMatch[1] : null);
    const hasStdinRead = /\breadFileSync\s*\(\s*0\b|\bprocess\.stdin\b/.test(srcText);
    const hasReadFile = /\breadFileSync\s*\(|\breadFile\s*\(/.test(srcText);
    const hasWriteFile = /\bwriteFileSync\s*\(|\bwriteFile\s*\(|\bappendFileSync\s*\(|\bcreateWriteStream\s*\(/.test(srcText);
    const hasJsonParse = /\bJSON\.parse\s*\(/.test(srcText);
    const usesArgv = /\bprocess\.argv\b/.test(srcText);

    const directArgvJson =
      /JSON\.parse\s*\(\s*(?:process\.argv\s*\[\s*(\d+)\s*\]|process\.argv\s*\.at\s*\(\s*-1\s*\)|([A-Za-z_$][\w$]*))/.exec(srcText);
    const argvVarBindings = new Map();
    for (const m of srcText.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*process\.argv\s*\[\s*(\d+)\s*\]/g)) {
      argvVarBindings.set(m[1], Number(m[2]));
    }
    const destructArgv = /\b(?:const|let|var)\s*\[\s*([^\]\n]+)\s*\]\s*=\s*process\.argv(?:\.slice\(\s*(\d+)\s*\))?/.exec(srcText);
    if (destructArgv) {
      const offset = destructArgv[2] ? Number(destructArgv[2]) : 0;
      const parts = destructArgv[1].split(',');
      parts.forEach((p, idx) => {
        const id = p.trim().split('=')[0].trim();
        if (/^[A-Za-z_$][\w$]*$/.test(id)) argvVarBindings.set(id, offset + idx);
      });
    }
    const sliceVar = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*process\.argv\.slice\s*\(\s*2\s*\)/.exec(srcText);
    if (sliceVar) {
      const sv = escapeRegExp(sliceVar[1]);
      for (const m of srcText.matchAll(new RegExp(`\\b(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*${sv}\\s*\\[\\s*(\\d+)\\s*\\]`, 'g'))) {
        argvVarBindings.set(m[1], 2 + Number(m[2]));
      }
    }

    const checkSafeRelPath = (rawCandidate) => {
      const norm = normalizeEntryRelPath(rawCandidate);
      const res = resolveInside(root, norm);
      if (!res) {
        unsafeReasons.push(`UNSAFE_PATH_TRAVERSAL:${rawCandidate}`);
        return null;
      }
      return res.rel;
    };

    const readsOnlyFixedConfig =
      hasReadFile &&
      !/readFile(?:Sync)?\s*\(\s*(?:process\.argv|[A-Za-z_$][\w$]*\s*[,)])/.test(srcText) &&
      /readFile(?:Sync)?\s*\(\s*['"`](?:package\.json|config\.json|\.env)['"`]/.test(srcText);

    let inputChannel = 'unknown';
    let inputArgIndex = null;
    let fixedInputRelPath = null;
    if (hasStdinRead) {
      inputChannel = 'stdin';
    } else if (directArgvJson && (!hasReadFile || readsOnlyFixedConfig)) {
      inputChannel = 'argv_json';
      inputArgIndex = directArgvJson[1]
        ? Number(directArgvJson[1])
        : (directArgvJson[2] && argvVarBindings.has(directArgvJson[2]) ? argvVarBindings.get(directArgvJson[2]) : 2 + fixedArgOffset);
    } else if (hasReadFile && resolvedInputFlag && usesArgv) {
      inputChannel = 'flag_file';
    } else if (hasReadFile && usesArgv) {
      const readArgMatch = /readFile(?:Sync)?\s*\(\s*(?:process\.argv\s*\[\s*(\d+)\s*\]|([A-Za-z_$][\w$]*))/.exec(srcText);
      if (readArgMatch) {
        if (readArgMatch[1]) {
          inputChannel = 'argv_file';
          inputArgIndex = Number(readArgMatch[1]);
        } else if (argvVarBindings.has(readArgMatch[2])) {
          inputChannel = 'argv_file';
          inputArgIndex = argvVarBindings.get(readArgMatch[2]);
        } else {
          const fixedRead = new RegExp(`\\b${escapeRegExp(readArgMatch[2])}\\s*=\\s*[^;\\n]*(['"\`])([^'"\`]+?\\.(?:json|txt|csv|tsv|jsonl|md))\\1`).exec(srcText);
          if (fixedRead) {
            inputChannel = 'fixed_file';
            fixedInputRelPath = checkSafeRelPath(fixedRead[2]);
          } else {
            inputChannel = 'argv_file';
            inputArgIndex = 2 + fixedArgOffset;
          }
        }
      } else {
        const litRead = /readFile(?:Sync)?\s*\(\s*[^,)]*?(['"`])([^'"`]+?\.(?:json|txt|csv|tsv|jsonl|md))\1/.exec(srcText);
        if (litRead) {
          inputChannel = 'fixed_file';
          fixedInputRelPath = checkSafeRelPath(litRead[2]);
        } else {
          inputChannel = 'argv_file';
          inputArgIndex = 2 + fixedArgOffset;
        }
      }
    } else if (hasReadFile) {
      const litRead = /readFile(?:Sync)?\s*\(\s*[^,)]*?(['"`])([^'"`]+?\.(?:json|txt|csv|tsv|jsonl|md))\1/.exec(srcText);
      if (litRead) {
        inputChannel = 'fixed_file';
        fixedInputRelPath = checkSafeRelPath(litRead[2]);
      }
    } else if (usesArgv && hasJsonParse) {
      inputChannel = 'argv_json';
      inputArgIndex = 2 + fixedArgOffset;
    }

    let outputChannel = 'stdout';
    let outputArgIndex = null;
    let fixedOutputRelPath = null;
    if (hasWriteFile) {
      if (resolvedOutputFlag && usesArgv) {
        outputChannel = 'flag_file';
      } else {
        const writeArgMatch = /(?:writeFile|appendFile|createWriteStream)(?:Sync)?\s*\(\s*(?:process\.argv\s*\[\s*(\d+)\s*\]|([A-Za-z_$][\w$]*))/.exec(srcText);
        if (writeArgMatch && writeArgMatch[1]) {
          outputChannel = 'argv_file';
          outputArgIndex = Number(writeArgMatch[1]);
        } else if (writeArgMatch && writeArgMatch[2] && argvVarBindings.has(writeArgMatch[2])) {
          outputChannel = 'argv_file';
          outputArgIndex = argvVarBindings.get(writeArgMatch[2]);
        } else {
          const litWrite = /(?:writeFile|appendFile|createWriteStream)(?:Sync)?\s*\(\s*[^,)]*?(['"`])([^'"`]+?\.(?:json|txt|csv|tsv|jsonl|md|out|log))\1/.exec(srcText);
          if (litWrite) {
            outputChannel = 'fixed_file';
            fixedOutputRelPath = checkSafeRelPath(litWrite[2]);
          } else if (writeArgMatch && writeArgMatch[2]) {
            const varWrite = new RegExp(`\\b${escapeRegExp(writeArgMatch[2])}\\s*=\\s*[^;\\n]*(['"\`])([^'"\`]+?\\.(?:json|txt|csv|tsv|jsonl|md|out|log))\\1`).exec(srcText);
            if (varWrite) {
              outputChannel = 'fixed_file';
              fixedOutputRelPath = checkSafeRelPath(varWrite[2]);
            } else if (inputChannel === 'argv_file') {
              outputChannel = 'argv_file';
              outputArgIndex = (inputArgIndex ?? 2 + fixedArgOffset) + 1;
            }
          }
        }
      }
    }

    let inputFormat = 'unknown';
    if (inputChannel === 'argv_json' || hasJsonParse) {
      inputFormat = 'json';
    } else if (/\.csv$/i.test(fixedInputRelPath || '') || /\.split\s*\(\s*['"],['"]\s*\)/.test(srcText)) {
      inputFormat = 'csv';
    } else if (/\.split\s*\(/.test(srcText) || inputChannel === 'argv_file' || inputChannel === 'flag_file' || inputChannel === 'stdin' || inputChannel === 'fixed_file') {
      inputFormat = 'lines_text';
    }

    const objFieldHints = [];
    for (const field of ['title', 'name', 'label', 'tag', 'text', 'subject', 'email', 'url', 'id', 'code', 'key']) {
      if (new RegExp(`\\.${field}\\b`).test(srcText)) objFieldHints.push(field);
    }

    return {
      inputChannel,
      inputFormat,
      inputArgIndex,
      inputFlagName: resolvedInputFlag,
      fixedInputRelPath,
      outputChannel,
      outputArgIndex,
      outputFlagName: resolvedOutputFlag,
      fixedOutputRelPath,
      objFieldHints,
    };
  };

  let analyzed = analyzeIoFromSource(clean);
  if (allLocalSources.length > 1) {
    const combinedAnalyzed = analyzeIoFromSource(combinedClean);
    if (analyzed.inputChannel === 'unknown') {
      analyzed = combinedAnalyzed;
    } else if (Array.isArray(combinedAnalyzed.objFieldHints) && combinedAnalyzed.objFieldHints.length > 0) {
      analyzed = {
        ...analyzed,
        objFieldHints: [...new Set([...(analyzed.objFieldHints || []), ...combinedAnalyzed.objFieldHints])],
      };
    }
  }
  if (unsafeReasons.length > 0) {
    return { safeToAutoProbe: false, unsafeReasons, inputChannel: 'unknown' };
  }

  return {
    safeToAutoProbe: analyzed.inputChannel !== 'unknown',
    unsafeReasons: analyzed.inputChannel === 'unknown' ? ['UNABLE_TO_DETERMINE_IO_CONTRACT'] : [],
    ...analyzed,
  };
}

function isLikelyCliArgArray(arr) {
  if (!Array.isArray(arr) || arr.length === 0) return false;
  return arr.some(
    (x) =>
      typeof x === 'string' &&
      (/^(?:--?[a-zA-Z][a-zA-Z0-9_-]*|node(?:\.exe)?|npm|pnpm|yarn)$/i.test(x.trim()) ||
        /\.(?:mjs|cjs|js|ts|test\.mjs|json|txt|csv)$/i.test(x.trim()) ||
        x.includes('__STRIPPED_TITLE__')),
  );
}

function scoreRealSampleCandidate(sample) {
  if (!sample) return -1;
  if (sample.shape === 'string_array' && Array.isArray(sample.raw)) {
    const arr = sample.raw;
    const hasBlank = arr.some((s) => typeof s === 'string' && s.trim().length === 0);
    const nonBlank = arr.filter((s) => typeof s === 'string' && s.trim().length > 0);
    const uniq = new Set(nonBlank);
    const hasDup = uniq.size < nonBlank.length;
    const hasSingleChar = [...uniq].some((s) => [...s].length === 1);
    const hasDigits = [...uniq].some((s) => /^\d+$/.test(s));
    return (hasBlank ? 10 : 0) + (hasDup ? 10 : 0) + Math.min(uniq.size, 12) * 3 + (hasSingleChar ? 3 : 0) + (hasDigits ? 3 : 0);
  }
  if (sample.shape === 'object_array' && Array.isArray(sample.raw)) {
    const f = sample.primaryTextField || 'title';
    const arr = sample.raw;
    const hasBlank = arr.some((o) => o && typeof o[f] === 'string' && o[f].trim().length === 0);
    const nonBlankKeys = arr.filter((o) => o && typeof o[f] === 'string' && o[f].trim().length > 0).map((o) => canonicalKeyOfItem(o));
    const uniq = new Set(nonBlankKeys);
    const hasDup = uniq.size < nonBlankKeys.length;
    return (hasBlank ? 10 : 0) + (hasDup ? 10 : 0) + Math.min(uniq.size, 12) * 3;
  }
  if (sample.shape === 'lines_text' && typeof sample.raw === 'string') {
    const lines = sample.raw.replace(/\r\n/g, '\n').split('\n');
    const nonBlank = lines.filter((l) => l.trim().length > 0);
    const uniq = new Set(nonBlank);
    return (nonBlank.length < lines.length ? 8 : 0) + (uniq.size < nonBlank.length ? 8 : 0) + Math.min(uniq.size, 12) * 3;
  }
  return 0;
}

function hasAmbiguousObjectDedupKey(sample) {
  if (!sample || sample.shape !== 'object_array' || !Array.isArray(sample.raw)) return false;
  const f = sample.primaryTextField || 'title';
  const idField = sample.idField;
  const byPrimary = new Map();
  const byId = new Map();
  for (const o of sample.raw) {
    if (!o || typeof o !== 'object') continue;
    const fullKey = canonicalKeyOfItem(o);
    if (typeof o[f] === 'string' && o[f].trim().length > 0) {
      const pk = o[f].trim();
      if (byPrimary.has(pk) && byPrimary.get(pk) !== fullKey) return true;
      byPrimary.set(pk, fullKey);
    }
    if (idField && o[idField] !== undefined && o[idField] !== null) {
      const ik = String(o[idField]).trim();
      if (ik && byId.has(ik) && byId.get(ik) !== fullKey) return true;
      byId.set(ik, fullKey);
    }
  }
  return false;
}
function hasUntrimmedValidEdges(sample) {
  if (!sample) return false;
  if (sample.shape === 'string_array' && Array.isArray(sample.raw)) {
    return sample.raw.some((s) => typeof s === 'string' && s.trim().length > 0 && s !== s.trim());
  }
  if (sample.shape === 'object_array' && Array.isArray(sample.raw)) {
    const f = sample.primaryTextField || 'title';
    return sample.raw.some((o) => o && typeof o[f] === 'string' && o[f].trim().length > 0 && o[f] !== o[f].trim());
  }
  if (sample.shape === 'lines_text' && typeof sample.raw === 'string' && !sample.csvHeader) {
    return sample.raw.replace(/\r\n/g, '\n').split('\n').some((l) => l.trim().length > 0 && l !== l.trim());
  }
  return false;
}

function extractDomainSeedsForEntrypoint(root, executedTestSources, ioContract) {
  const tryParseSampleArray = (arr, source) => {
    if (!Array.isArray(arr) || arr.length === 0) return null;
    if (arr.every((x) => typeof x === 'string')) {
      if (isLikelyCliArgArray(arr)) return null;
      const valid = [...new Set(arr.map((s) => s.trim()).filter(Boolean))];
      if (valid.length === 0) return null;
      return { shape: 'string_array', validStrings: valid, raw: arr, source };
    }
    if (arr.every((x) => x && typeof x === 'object' && !Array.isArray(x))) {
      const sampleObj = arr.find((o) => Object.values(o).some((v) => typeof v === 'string' && v.trim().length > 0)) || arr[0];
      const textFields = ['title', 'name', 'label', 'tag', 'text', 'subject', 'value', 'email', 'url']
        .filter((k) => typeof sampleObj[k] === 'string');
      const primaryTextField = textFields[0] || Object.keys(sampleObj).find((k) => typeof sampleObj[k] === 'string') || 'title';
      const idField = ['id', 'invId', 'key', 'code', 'slug', 'url', 'email'].find((k) => k in sampleObj) || null;
      return { shape: 'object_array', template: sampleObj, primaryTextField, idField, raw: arr, source };
    }
    return null;
  };

  const candidates = [];
  const seenCandKey = new Set();
  const pushCandidate = (cand) => {
    if (!cand) return;
    const key = `${cand.shape}:${canonicalKeyOfItem(cand.raw)}`;
    if (seenCandKey.has(key)) return;
    seenCandKey.add(key);
    candidates.push(cand);
  };

  if (ioContract.fixedInputRelPath) {
    const abs = join(root, ioContract.fixedInputRelPath);
    if (existsSync(abs)) {
      const raw = readFileSync(abs, 'utf8');
      try {
        const parsed = JSON.parse(raw.replace(/^\uFEFF/, ''));
        pushCandidate(tryParseSampleArray(parsed, 'fixed_input_file'));
      } catch {
        const lines = raw.replace(/\r\n/g, '\n').split('\n').map((l) => l.trim()).filter(Boolean);
        if (lines.length > 0) {
          const isCsv = ioContract.inputFormat === 'csv' && lines[0]?.includes(',');
          pushCandidate({ shape: 'lines_text', sampleLines: lines, raw: raw.replace(/\r\n/g, '\n'), csvHeader: isCsv ? lines[0] : null, source: 'fixed_input_file' });
        }
      }
    }
  }

  for (const src of executedTestSources || []) {
    const clean = stripCommentsAndTestTitles(src);
    for (const inner of extractBalancedBrackets(clean, '[', ']')) {
      const trimmed = `[${inner}]`;
      if (trimmed.length > 4000) continue;
      try {
        const jsonLike = trimmed
          .replace(/'([^'\\]*(?:\\.[^'\\]*)*)'/g, (_, g1) => JSON.stringify(g1))
          .replace(/([{,]\s*)([A-Za-z_$][\w$]*)\s*:/g, '$1"$2":')
          .replace(/,\s*([\]}])/g, '$1');
        const parsed = JSON.parse(jsonLike);
        pushCandidate(tryParseSampleArray(parsed, 'executed_test_sample'));
      } catch {}
    }
  }

  const seedPolicy = loadTrustedProjectExclusions(root);
  const seedRootReal = realpathSafe(root);
  const probeDataDirs = [root, join(root, 'samples'), join(root, 'fixtures'), join(root, 'data')];
  for (const dir of probeDataDirs) {
    if (!existsSync(dir)) continue;
    if (dir !== root) {
      const dirRel = relative(root, dir).replace(/\\/g, '/');
      const dirCheck = inspectSafeProjectEntry(root, seedRootReal, dirRel, seedPolicy);
      if (!dirCheck.allowed || !dirCheck.lst?.isDirectory()) continue;
    }
    let ents = [];
    try { ents = readdirSync(dir, { withFileTypes: true }); } catch {}
    for (const ent of ents) {
      if (!ent.isFile() || ent.isSymbolicLink()) continue;
      if (/^(?:package|package-lock|tsconfig|regression-manifest)\.json$/i.test(ent.name)) continue;
      if (!/\.(?:json|txt|csv|tsv)$/i.test(ent.name)) continue;
      const full = join(dir, ent.name);
      const relFile = relative(root, full).replace(/\\/g, '/');
      const fileCheck = inspectSafeProjectEntry(root, seedRootReal, relFile, seedPolicy);
      if (!fileCheck.allowed || !fileCheck.lst?.isFile()) continue;
      try {
        if (fileCheck.lst.size === 0 || fileCheck.lst.size > 65536) continue;
        const raw = readFileSync(fileCheck.abs, 'utf8');
        if (/\.json$/i.test(ent.name)) {
          const parsed = JSON.parse(raw.replace(/^\uFEFF/, ''));
          pushCandidate(tryParseSampleArray(parsed, `project_data:${ent.name}`));
        } else {
          const lines = raw.replace(/\r\n/g, '\n').split('\n').map((l) => l.trim()).filter(Boolean);
          if (lines.length > 0) {
            const isCsv = /\.csv$/i.test(ent.name) && lines[0]?.includes(',');
            pushCandidate({ shape: 'lines_text', sampleLines: lines, raw: raw.replace(/\r\n/g, '\n'), csvHeader: isCsv ? lines[0] : null, source: `project_data:${ent.name}` });
          }
        }
      } catch {}
    }
  }

  const preferredShape =
    ioContract.inputFormat === 'lines_text' || ioContract.inputFormat === 'csv'
      ? 'lines_text'
      : ioContract.objFieldHints?.length > 0 && candidates.some((c) => c.shape === 'object_array')
        ? 'object_array'
        : candidates[0]?.shape || null;

  const shapeMatches = preferredShape ? candidates.filter((c) => c.shape === preferredShape) : candidates;
  const pool = shapeMatches.length > 0 ? shapeMatches : candidates;
  const ranked = [...pool].sort((a, b) => scoreRealSampleCandidate(b) - scoreRealSampleCandidate(a));

  const realSamples = [];
  for (const cand of ranked) {
    if (hasUntrimmedValidEdges(cand)) continue;
    if (hasAmbiguousObjectDedupKey(cand)) continue;
    const isSubsetOfExisting = realSamples.some((prev) => {
      if (prev.shape !== cand.shape) return false;
      if (cand.shape === 'string_array') {
        const prevValid = computeIndependentExpectedItems({ raw: prev.raw, shape: 'string_array' }, { filterBlank: true, dedup: true });
        return canonicalKeyOfItem(prevValid) === canonicalKeyOfItem(cand.raw);
      }
      if (cand.shape === 'object_array') {
        const prevValid = computeIndependentExpectedItems({ raw: prev.raw, shape: 'object_array', primaryField: prev.primaryTextField }, { filterBlank: true, dedup: true });
        return canonicalKeyOfItem(prevValid) === canonicalKeyOfItem(cand.raw);
      }
      return false;
    });
    if (isSubsetOfExisting) continue;
    realSamples.push(cand);
    if (realSamples.length >= 2) break;
  }

  if (ranked.length > 0) {
    const primary = ranked[0];
    return { ...primary, realSamples };
  }

  if (ioContract.inputFormat === 'lines_text' || ioContract.inputFormat === 'csv') {
    return { shape: 'lines_text', sampleLines: ['item_alpha', 'item_beta'], realSamples: [] };
  }
  const textHint = ioContract.objFieldHints?.find((f) => ['title', 'name', 'label', 'tag', 'text', 'subject', 'email'].includes(f));
  if (textHint) {
    const idHint = ioContract.objFieldHints.find((f) => ['id', 'code', 'key', 'url'].includes(f)) || null;
    const tpl = { [textHint]: 'sample_item' };
    if (idHint && idHint !== textHint) tpl[idHint] = 'ID-1';
    return { shape: 'object_array', template: tpl, primaryTextField: textHint, idField: idHint, realSamples: [] };
  }
  return { shape: 'string_array', validStrings: ['item_alpha', 'item_beta'], realSamples: [] };
}

function deriveDeterministicCleaningSpec(reqs = [], contract = null) {
  const list = Array.isArray(reqs) ? reqs : [];
  const plain = String(contract?.plainRequest || '');
  const filterBlank = list.some(
    (r) => r.kind === 'filter_or_constraint' && BLANK_CLAUSE_RE.test(r.clause || ''),
  );
  const dedup = list.some((r) => r.kind === 'idempotency_no_duplicate');
  const preserveOriginal = list.some(
    (r) =>
      r.kind === 'immutability_preserve_data' ||
      (/(?:不改动|不能改动|不得改动|不能修改|不得修改|不改变|不能改变).*(?:原|输入)/.test(r.clause || '') &&
        !/(?:输出|返回).*0\s*冲突/.test(r.clause || '')),
  );
  const preserveOrder =
    /(?:保持原顺序|保持原有顺序|保持顺序|按原顺序|原顺序输出|顺序不变|保留原序|keep\s+order|preserve\s+order)/i.test(plain) ||
    list.some((r) => /(?:保持原顺序|保持原有顺序|保持顺序|按原顺序|原顺序输出|顺序不变|保留原序|keep\s+order|preserve\s+order)/i.test(r.clause || ''));
  return { filterBlank, dedup, preserveOriginal, preserveOrder };
}

function canonicalKeyOfItem(val) {
  if (val === null) return 'null';
  const t = typeof val;
  if (t === 'string') return `str:${JSON.stringify(val)}`;
  if (t === 'number') return `num:${Object.is(val, -0) ? '-0' : String(val)}`;
  if (t === 'boolean') return `bool:${val}`;
  if (Array.isArray(val)) return `arr:[${val.map((x) => canonicalKeyOfItem(x)).join(',')}]`;
  if (t === 'object') {
    const keys = Object.keys(val).sort();
    return `obj:{${keys.map((k) => `${JSON.stringify(k)}:${canonicalKeyOfItem(val[k])}`).join(',')}}`;
  }
  return `other:${String(val)}`;
}

function computeIndependentExpectedItems({ raw, shape, primaryField = 'title', csvHeader = null }, spec) {
  if (shape === 'string_array') {
    let out = Array.isArray(raw) ? [...raw] : [];
    if (spec.filterBlank) out = out.filter((s) => typeof s === 'string' && s.trim().length > 0);
    if (spec.dedup) {
      const seen = new Set();
      out = out.filter((s) => {
        const k = `str:${s}`;
        if (seen.has(k)) return false;
        seen.add(k);
        return true;
      });
    }
    return out;
  }
  if (shape === 'object_array') {
    let out = Array.isArray(raw) ? raw.map((o) => ({ ...o })) : [];
    if (spec.filterBlank) {
      out = out.filter((o) => o && typeof o === 'object' && typeof o[primaryField] === 'string' && o[primaryField].trim().length > 0);
    }
    if (spec.dedup) {
      const seen = new Set();
      out = out.filter((o) => {
        const k = canonicalKeyOfItem(o);
        if (seen.has(k)) return false;
        seen.add(k);
        return true;
      });
    }
    return out;
  }
  const lines = String(raw || '').replace(/\r\n/g, '\n').split('\n');
  if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
  if (csvHeader) {
    const header = lines[0];
    let body = lines.slice(1);
    if (spec.filterBlank) body = body.filter((l) => l.split(',')[0].trim().length > 0);
    if (spec.dedup) {
      const seen = new Set();
      body = body.filter((l) => {
        if (seen.has(l)) return false;
        seen.add(l);
        return true;
      });
    }
    return [header, ...body];
  }
  let out = [...lines];
  if (spec.filterBlank) out = out.filter((l) => l.trim().length > 0);
  if (spec.dedup) {
    const seen = new Set();
    out = out.filter((l) => {
      if (seen.has(l)) return false;
      seen.add(l);
      return true;
    });
  }
  return out;
}

function compareObservedWithExpected({ observedItems, expectedItems, preserveOrder = false }) {
  const actual = Array.isArray(observedItems) ? observedItems : [];
  const expected = Array.isArray(expectedItems) ? expectedItems : [];
  const expCounts = new Map();
  const expSampleByKey = new Map();
  for (const item of expected) {
    const k = canonicalKeyOfItem(item);
    expCounts.set(k, (expCounts.get(k) || 0) + 1);
    if (!expSampleByKey.has(k)) expSampleByKey.set(k, item);
  }
  const actCounts = new Map();
  const actSampleByKey = new Map();
  for (const item of actual) {
    const k = canonicalKeyOfItem(item);
    actCounts.set(k, (actCounts.get(k) || 0) + 1);
    if (!actSampleByKey.has(k)) actSampleByKey.set(k, item);
  }

  const missingItems = [];
  for (const [k, cnt] of expCounts.entries()) {
    const got = actCounts.get(k) || 0;
    for (let i = got; i < cnt; i++) missingItems.push(expSampleByKey.get(k));
  }
  const unexpectedItems = [];
  for (const [k, cnt] of actCounts.entries()) {
    const want = expCounts.get(k) || 0;
    for (let i = want; i < cnt; i++) unexpectedItems.push(actSampleByKey.get(k));
  }

  let orderMismatch = false;
  if (preserveOrder && missingItems.length === 0 && unexpectedItems.length === 0 && actual.length === expected.length) {
    for (let i = 0; i < expected.length; i++) {
      if (canonicalKeyOfItem(actual[i]) !== canonicalKeyOfItem(expected[i])) {
        orderMismatch = true;
        break;
      }
    }
  }

  return {
    exactMatch: actual.length === expected.length && missingItems.length === 0 && unexpectedItems.length === 0 && !orderMismatch,
    countMismatch: actual.length !== expected.length,
    expectedCount: expected.length,
    actualCount: actual.length,
    missingItems,
    unexpectedItems,
    orderMismatch,
  };
}

function buildDistinctProbeObject(template, primaryField, val, tagStr, seqNum) {
  const o = { ...(template || {}) };
  const slugTag = String(tagStr || 'item').toLowerCase().replace(/[^a-z0-9_-]/g, '-');
  for (const keyField of ['id', 'invId', 'key', 'code', 'slug']) {
    if (keyField !== primaryField && keyField in o) {
      o[keyField] = typeof o[keyField] === 'number' ? seqNum : tagStr;
    }
  }
  if ('url' in o && primaryField !== 'url') {
    o.url = `https://example.invalid/${slugTag}`;
  }
  if ('email' in o && primaryField !== 'email') {
    o.email = `${slugTag}@example.invalid`;
  }
  o[primaryField] = val;
  return o;
}

function buildComprehensiveEntrypointProbes(seed, ioContract, spec = { filterBlank: true, dedup: true }) {
  const withExpected = (probeObj) => ({
    ...probeObj,
    expectedItems: computeIndependentExpectedItems(probeObj, spec),
  });
  const probes = [];
  const seenSerialized = new Set();
  const pushProbe = (probeObj) => {
    if (!probeObj || seenSerialized.has(probeObj.serialized)) return;
    seenSerialized.add(probeObj.serialized);
    probes.push(withExpected(probeObj));
  };

  if (seed.shape === 'object_array') {
    const f = seed.primaryTextField || 'title';
    const makeObj = (val, idStr, idNum) => buildDistinctProbeObject(seed.template, f, val, idStr, idNum);
    for (let i = 0; i < (seed.realSamples || []).length; i++) {
      const rs = seed.realSamples[i];
      if (rs.shape === 'object_array' && Array.isArray(rs.raw) && rs.raw.length > 0) {
        pushProbe({
          id: `real-sample-${i + 1}`,
          category: 'real_project_sample',
          sampleSource: rs.source || 'project',
          raw: rs.raw,
          serialized: JSON.stringify(rs.raw),
          shape: 'object_array',
          primaryField: rs.primaryTextField || f,
        });
      }
    }
    const multiVals = ['甲', '1024', 'alpha', '晴空', '远山', 'item-7'];
    const multiObjs = multiVals.map((v, idx) => makeObj(v, `DM-${idx + 1}`, 301 + idx));
    const diverseMultiRaw = [
      ...(spec.filterBlank ? [makeObj('  ', 'DM-B1', 390), makeObj('', 'DM-B2', 391)] : []),
      multiObjs[0],
      multiObjs[1],
      ...(spec.dedup ? [{ ...multiObjs[0] }] : []),
      multiObjs[2],
      multiObjs[3],
      ...(spec.filterBlank ? [makeObj('\t', 'DM-B3', 392)] : []),
      multiObjs[4],
      multiObjs[5],
      ...(spec.dedup ? [{ ...multiObjs[3] }] : []),
    ];
    pushProbe({ id: 'boundary-diverse-multi', category: 'diverse_multi_batch', raw: diverseMultiRaw, serialized: JSON.stringify(diverseMultiRaw), shape: 'object_array', primaryField: f });

    const emptyRaw = spec.filterBlank
      ? [makeObj('', 'EMP-1', 101), makeObj('   ', 'EMP-2', 102), makeObj('\t', 'EMP-3', 103)]
      : [];
    pushProbe({ id: 'boundary-empty', category: 'empty_result', raw: emptyRaw, serialized: JSON.stringify(emptyRaw), shape: 'object_array', primaryField: f });

    if (spec.filterBlank) {
      const singleBlankObj = [makeObj('   ', 'SBL-1', 151)];
      pushProbe({ id: 'boundary-single-blank', category: 'single_blank', raw: singleBlankObj, serialized: JSON.stringify(singleBlankObj), shape: 'object_array', primaryField: f });
    }
    const singleValidObj = [makeObj('独', 'SVL-1', 152)];
    pushProbe({ id: 'boundary-single-valid', category: 'single_valid', raw: singleValidObj, serialized: JSON.stringify(singleValidObj), shape: 'object_array', primaryField: f });

    const singleObj = makeObj('孤舟', 'SGL-1', 201);
    const smallSingleRaw = spec.dedup ? [singleObj, { ...singleObj }] : spec.filterBlank ? [makeObj('  ', 'SGL-B', 200), singleObj] : [singleObj];
    pushProbe({ id: 'boundary-small-single', category: 'small_batch_single', raw: smallSingleRaw, serialized: JSON.stringify(smallSingleRaw), shape: 'object_array', primaryField: f });

    if (spec.dedup && spec.filterBlank) {
      const smallBlankRaw = [makeObj('  ', 'SB-0', 210), makeObj('青灯', 'SB-1', 211)];
      pushProbe({ id: 'boundary-small-blank-single', category: 'small_batch_blank', raw: smallBlankRaw, serialized: JSON.stringify(smallBlankRaw), shape: 'object_array', primaryField: f });
    }

    const freshVals = ['乙', '8080', 'delta', '星河', '灯塔'];
    const freshObjs = freshVals.map((v, idx) => makeObj(v, `FM-${idx + 1}`, 401 + idx));
    const freshMultiRaw = [
      ...(spec.filterBlank ? [makeObj('\n ', 'FM-B1', 490)] : []),
      freshObjs[0],
      freshObjs[1],
      freshObjs[2],
      ...(spec.dedup ? [{ ...freshObjs[1] }] : []),
      freshObjs[3],
      freshObjs[4],
    ];
    pushProbe({ id: 'anti-hardcode-multi', category: 'anti_hardcode_multi', raw: freshMultiRaw, serialized: JSON.stringify(freshMultiRaw), shape: 'object_array', primaryField: f });
    return probes;
  }

  if (seed.shape === 'lines_text' || ioContract.inputFormat === 'lines_text' || ioContract.inputFormat === 'csv') {
    const isCsvWithHeader = ioContract.inputFormat === 'csv' && Array.isArray(seed.sampleLines) && seed.sampleLines[0]?.includes(',');
    for (let i = 0; i < (seed.realSamples || []).length; i++) {
      const rs = seed.realSamples[i];
      if (rs.shape === 'lines_text' && typeof rs.raw === 'string' && rs.raw.trim().length > 0) {
        pushProbe({
          id: `real-sample-${i + 1}`,
          category: 'real_project_sample',
          sampleSource: rs.source || 'project',
          raw: rs.raw,
          serialized: rs.raw,
          shape: 'lines_text',
          csvHeader: rs.csvHeader || null,
        });
      }
    }
    if (isCsvWithHeader) {
      const header = seed.sampleLines[0];
      const cols = header.split(',').length;
      const pad = (v, seq) => [v, ...Array.from({ length: Math.max(0, cols - 1) }, (_, idx) => `c${seq}_${idx + 1}`)].join(',');
      const dm = ['甲', '1024', 'alpha', '晴空', '远山', 'item-7'].map((v, idx) => pad(v, 10 + idx));
      const diverseCsv = [
        header,
        ...(spec.filterBlank ? [pad('  ', 90), pad('', 91)] : []),
        dm[0],
        dm[1],
        ...(spec.dedup ? [dm[0]] : []),
        dm[2],
        dm[3],
        dm[4],
        dm[5],
      ].join('\n') + '\n';
      pushProbe({ id: 'boundary-diverse-multi', category: 'diverse_multi_batch', raw: diverseCsv, serialized: diverseCsv, shape: 'lines_text', csvHeader: header });

      const emptyCsv = [header, ...(spec.filterBlank ? [pad('  ', 0), pad('', 1)] : [])].join('\n') + '\n';
      pushProbe({ id: 'boundary-empty', category: 'empty_result', raw: emptyCsv, serialized: emptyCsv, shape: 'lines_text', csvHeader: header });

      if (spec.filterBlank) {
        const singleBlankCsv = [header, pad('   ', 2)].join('\n') + '\n';
        pushProbe({ id: 'boundary-single-blank', category: 'single_blank', raw: singleBlankCsv, serialized: singleBlankCsv, shape: 'lines_text', csvHeader: header });
      }
      const singleValidCsv = [header, pad('独', 3)].join('\n') + '\n';
      pushProbe({ id: 'boundary-single-valid', category: 'single_valid', raw: singleValidCsv, serialized: singleValidCsv, shape: 'lines_text', csvHeader: header });

      const singleRow = pad('孤舟', 5);
      const smallCsv = [header, ...(spec.dedup ? [singleRow, singleRow] : spec.filterBlank ? [pad('  ', 4), singleRow] : [singleRow])].join('\n') + '\n';
      pushProbe({ id: 'boundary-small-single', category: 'small_batch_single', raw: smallCsv, serialized: smallCsv, shape: 'lines_text', csvHeader: header });

      const fm = ['乙', '8080', 'delta', '星河', '灯塔'].map((v, idx) => pad(v, 20 + idx));
      const freshCsv = [header, ...(spec.filterBlank ? [pad(' ', 92)] : []), fm[0], fm[1], fm[2], ...(spec.dedup ? [fm[1]] : []), fm[3], fm[4]].join('\n') + '\n';
      pushProbe({ id: 'anti-hardcode-multi', category: 'anti_hardcode_multi', raw: freshCsv, serialized: freshCsv, shape: 'lines_text', csvHeader: header });
      return probes;
    }

    const diverseLines = [
      ...(spec.filterBlank ? ['  ', '', '\t'] : []),
      '甲',
      '1024',
      ...(spec.dedup ? ['甲'] : []),
      'alpha',
      '晴空',
      '远山',
      'item-7',
      ...(spec.dedup ? ['1024'] : []),
    ].join('\n') + '\n';
    pushProbe({ id: 'boundary-diverse-multi', category: 'diverse_multi_batch', raw: diverseLines, serialized: diverseLines, shape: 'lines_text' });

    const emptyLines = spec.filterBlank ? '  \n\n\t\n \n' : '';
    pushProbe({ id: 'boundary-empty', category: 'empty_result', raw: emptyLines, serialized: emptyLines, shape: 'lines_text' });

    if (spec.filterBlank) {
      pushProbe({ id: 'boundary-single-blank', category: 'single_blank', raw: '   \n', serialized: '   \n', shape: 'lines_text' });
    }
    pushProbe({ id: 'boundary-single-valid', category: 'single_valid', raw: '独\n', serialized: '独\n', shape: 'lines_text' });

    const smallLines = (spec.dedup ? ['孤舟', '孤舟'] : spec.filterBlank ? ['  ', '孤舟'] : ['孤舟']).join('\n') + '\n';
    pushProbe({ id: 'boundary-small-single', category: 'small_batch_single', raw: smallLines, serialized: smallLines, shape: 'lines_text' });

    if (spec.dedup && spec.filterBlank) {
      const smallBlankLines = ['  ', '青灯'].join('\n') + '\n';
      pushProbe({ id: 'boundary-small-blank-single', category: 'small_batch_blank', raw: smallBlankLines, serialized: smallBlankLines, shape: 'lines_text' });
    }

    const freshLines = [
      ...(spec.filterBlank ? ['\t ', '  '] : []),
      '乙',
      '8080',
      'delta',
      ...(spec.dedup ? ['8080'] : []),
      '星河',
      '灯塔',
    ].join('\n') + '\n';
    pushProbe({ id: 'anti-hardcode-multi', category: 'anti_hardcode_multi', raw: freshLines, serialized: freshLines, shape: 'lines_text' });
    return probes;
  }

  for (let i = 0; i < (seed.realSamples || []).length; i++) {
    const rs = seed.realSamples[i];
    if (rs.shape === 'string_array' && Array.isArray(rs.raw) && rs.raw.length > 0) {
      pushProbe({
        id: `real-sample-${i + 1}`,
        category: 'real_project_sample',
        sampleSource: rs.source || 'project',
        raw: rs.raw,
        serialized: JSON.stringify(rs.raw),
        shape: 'string_array',
      });
    }
  }

  const diverseMultiArr = [
    ...(spec.filterBlank ? ['  ', '', ' ', '\t'] : []),
    '单',
    '1024',
    ...(spec.dedup ? ['单'] : []),
    'alpha',
    '晴空',
    '远山',
    'item-7',
    'v2.1',
    ...(spec.dedup ? ['1024'] : []),
    ...(spec.filterBlank ? ['   '] : []),
  ];
  pushProbe({ id: 'boundary-diverse-multi', category: 'diverse_multi_batch', raw: diverseMultiArr, serialized: JSON.stringify(diverseMultiArr), shape: 'string_array' });

  const emptyArr = spec.filterBlank ? ['', '  ', '\t', '\n '] : [];
  pushProbe({ id: 'boundary-empty', category: 'empty_result', raw: emptyArr, serialized: JSON.stringify(emptyArr), shape: 'string_array' });

  if (spec.filterBlank) {
    pushProbe({ id: 'boundary-single-blank', category: 'single_blank', raw: ['   '], serialized: JSON.stringify(['   ']), shape: 'string_array' });
  }
  pushProbe({ id: 'boundary-single-valid', category: 'single_valid', raw: ['独'], serialized: JSON.stringify(['独']), shape: 'string_array' });

  const smallSingleArr = spec.dedup ? ['孤舟', '孤舟'] : spec.filterBlank ? ['  ', '孤舟'] : ['孤舟'];
  pushProbe({ id: 'boundary-small-single', category: 'small_batch_single', raw: smallSingleArr, serialized: JSON.stringify(smallSingleArr), shape: 'string_array' });

  if (spec.dedup && spec.filterBlank) {
    const smallBlankArr = ['  ', '青灯'];
    pushProbe({ id: 'boundary-small-blank-single', category: 'small_batch_blank', raw: smallBlankArr, serialized: JSON.stringify(smallBlankArr), shape: 'string_array' });
  }

  const freshMultiArr = [
    ...(spec.filterBlank ? ['\n ', '  '] : []),
    '甲',
    '404',
    'beta',
    ...(spec.dedup ? ['404'] : []),
    '星河',
    '灯塔',
    'k-9',
    ...(spec.filterBlank ? ['   '] : []),
  ];
  pushProbe({ id: 'anti-hardcode-multi', category: 'anti_hardcode_multi', raw: freshMultiArr, serialized: JSON.stringify(freshMultiArr), shape: 'string_array' });

  return probes;
}

function extractItemsFromObservedOutput(rawText) {
  const s = String(rawText ?? '').replace(/^\uFEFF/, '');
  const trimmed = s.trim();
  if (!trimmed) return { ok: true, format: 'empty_text', items: [], metadataMismatch: false, errorEnvelope: false };
  try {
    const parsed = JSON.parse(trimmed);
    if (Array.isArray(parsed)) {
      return { ok: true, format: 'json_array', items: parsed, metadataMismatch: false, errorEnvelope: false };
    }
    if (parsed && typeof parsed === 'object') {
      const errorEnvelope =
        parsed.ok === false ||
        parsed.success === false ||
        Boolean(parsed.error) ||
        Boolean(parsed.err) ||
        (Array.isArray(parsed.errors) && parsed.errors.length > 0) ||
        (typeof parsed.status === 'string' && /^(?:error|fail|failed)$/i.test(parsed.status.trim())) ||
        (typeof parsed.errorCode === 'number' && parsed.errorCode !== 0);
      const preferredKeys = ['items', 'titles', 'tags', 'notes', 'records', 'rows', 'data', 'results', 'list', 'output', 'entries', 'contacts', 'lines'];
      const diagnosticArrayKeyRe = /^(?:dropped|removed|filtered|skipped|invalid|duplicates|rejected|errors|warnings)$/i;
      const allArrayKeys = Object.keys(parsed).filter((k) => Array.isArray(parsed[k]));
      let arrKey = preferredKeys.find((k) => Array.isArray(parsed[k]));
      if (!arrKey) arrKey = allArrayKeys.find((k) => !diagnosticArrayKeyRe.test(k)) || allArrayKeys[0];
      if (arrKey) {
        const items = parsed[arrKey];
        let metadataMismatch = false;
        const hasExplicitValidCount = typeof parsed.validCount === 'number' || typeof parsed.exportedCount === 'number';
        const countKeys = hasExplicitValidCount
          ? ['validCount', 'exportedCount', 'length', 'size', 'numItems']
          : ['count', 'total', 'validCount', 'exportedCount', 'length', 'size', 'numItems'];
        for (const ck of countKeys) {
          if (typeof parsed[ck] === 'number' && parsed[ck] !== items.length) {
            metadataMismatch = true;
          }
        }
        const extraArrays = allArrayKeys
          .filter((k) => k !== arrKey && !diagnosticArrayKeyRe.test(k))
          .map((k) => ({ key: k, value: parsed[k] }));
        return { ok: true, format: 'json_envelope', envelopeKey: arrKey, items, metadataMismatch, errorEnvelope, extraArrays };
      }
      return { ok: true, format: 'json_object', items: [parsed], metadataMismatch: false, errorEnvelope, extraArrays: [] };
    }
    return { ok: true, format: 'json_primitive', items: [parsed], metadataMismatch: false, errorEnvelope: false };
  } catch {}

  const lines = s.replace(/\r\n/g, '\n').split('\n');
  if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
  return { ok: true, format: 'lines_text', items: lines, metadataMismatch: false, errorEnvelope: false };
}

function evaluateEntrypointProbeOutput({ probe, rawOutput, reqs, spec = null, inputImmutableOk, outputFreshOk, observedLinesTextFormat = false }) {
  const failures = [];
  if (!outputFreshOk) {
    failures.push({ reqId: 'ALL', code: 'ENTRYPOINT_OUTPUT_MISSING_OR_STALE', detail: '目标输出文件未生成或仍残留旧哨兵内容（可能写错文件或沿用旧制品）' });
    return { ok: false, failures };
  }
  const effectiveSpec = spec || deriveDeterministicCleaningSpec(reqs);
  const expectedItems = Array.isArray(probe.expectedItems)
    ? probe.expectedItems
    : computeIndependentExpectedItems(probe, effectiveSpec);
  const extracted = extractItemsFromObservedOutput(rawOutput);
  const allowEmptyText =
    extracted.format === 'empty_text' &&
    expectedItems.length === 0 &&
    !probe.csvHeader &&
    (probe.shape === 'lines_text' || observedLinesTextFormat);
  if (!extracted.ok || (extracted.format === 'empty_text' && !allowEmptyText)) {
    failures.push({ reqId: 'ALL', code: 'ENTRYPOINT_EMPTY_OUTPUT', detail: '指定入口输出为空，无法验证业务结果' });
    return { ok: false, failures };
  }
  if (extracted.errorEnvelope) {
    failures.push({ reqId: 'ALL', code: 'ENTRYPOINT_ERROR_ENVELOPE', detail: '指定入口返回了错误信封对象 (ok=false 或含 error 字段)' });
  }
  if (extracted.metadataMismatch) {
    failures.push({ reqId: 'ALL', code: 'ENTRYPOINT_OUTPUT_COUNT_MISMATCH', detail: '输出对象中的计数 metadata 与实际条目数不一致' });
  }
  const items = extracted.items;

  for (const req of reqs) {
    const isImmutClause =
      req.kind === 'immutability_preserve_data' ||
      (/(?:不改动|不能改动|不得改动|不能修改|不得修改|不改变|不能改变).*(?:原|输入)/.test(req.clause || '') &&
        !/(?:输出|返回).*0\s*冲突/.test(req.clause || ''));
    if (isImmutClause) {
      if (!inputImmutableOk) {
        failures.push({ reqId: req.id, code: 'ENTRYPOINT_MUTATED_ORIGINAL_INPUT', detail: '执行指定入口后原始输入文件或原项目文件发生改动' });
      }
      continue;
    }
    if (req.kind === 'filter_or_constraint') {
      const isBlank = BLANK_CLAUSE_RE.test(req.clause || '');
      if (isBlank && (runtimeValueContainsBlankString(items) || (extracted.extraArrays || []).some((ea) => runtimeValueContainsBlankString(ea.value)))) {
        failures.push({ reqId: req.id, code: 'ENTRYPOINT_STILL_CONTAINS_BLANK', detail: '指定入口实际输出仍残留空白项' });
      }
      continue;
    }
    if (req.kind === 'idempotency_no_duplicate') {
      if (runtimeArrayHasExactNonBlankDuplicate(items) || (extracted.extraArrays || []).some((ea) => runtimeArrayHasExactNonBlankDuplicate(ea.value))) {
        failures.push({ reqId: req.id, code: 'ENTRYPOINT_STILL_CONTAINS_DUPLICATE', detail: '指定入口实际输出仍存在重复项' });
      }
      continue;
    }
  }

  const cmp = compareObservedWithExpected({
    observedItems: items,
    expectedItems,
    preserveOrder: Boolean(effectiveSpec.preserveOrder),
  });
  if (!cmp.exactMatch) {
    if (cmp.countMismatch) {
      failures.push({
        reqId: 'ALL',
        code: 'ENTRYPOINT_OUTPUT_COUNT_MISMATCH',
        detail: `指定入口实际输出条数 (${cmp.actualCount}) 与独立计算的期望条数 (${cmp.expectedCount}) 不一致`,
      });
    }
    if (cmp.missingItems.length > 0) {
      failures.push({
        reqId: 'ALL',
        code: 'ENTRYPOINT_OUTPUT_MISSING_OR_MODIFIED_ITEMS',
        detail: `指定入口输出缺少期望精确条目或条目被改写 (missing=${JSON.stringify(cmp.missingItems).slice(0, 240)})`,
      });
    }
    if (cmp.unexpectedItems.length > 0) {
      failures.push({
        reqId: 'ALL',
        code: 'ENTRYPOINT_OUTPUT_UNEXPECTED_OR_MODIFIED_ITEMS',
        detail: `指定入口输出包含多余、凭空新增或被改写条目 (unexpected=${JSON.stringify(cmp.unexpectedItems).slice(0, 240)})`,
      });
    }
    if (cmp.orderMismatch) {
      failures.push({
        reqId: 'ALL',
        code: 'ENTRYPOINT_OUTPUT_ORDER_MISMATCH',
        detail: '指定入口输出顺序与需求约定的原顺序不一致',
      });
    }
  }

  return {
    ok: failures.length === 0,
    failures,
    extractedFormat: extracted.format,
    itemCount: items.length,
    expectedCount: expectedItems.length,
    expectedItems,
  };
}

function isClauseDeterministicallyAutoProbable(req, contract = null) {
  if (!req) return false;
  const eps = Array.isArray(contract?.declaredEntrypoints) ? contract.declaredEntrypoints : [];
  const outs = Array.isArray(contract?.declaredOutputTargets) ? contract.declaredOutputTargets : [];
  const normClause = String(req.clause || '').trim().replace(/\\/g, '/');
  const stripped = stripDeclaredEntriesAndOutputs(normClause, eps, outs);
  const stripCleanTokens = (text) =>
    stripNeutralDomainObjectBeforeExport(text)
      .replace(/(?:修复|修改|改进|优化|调整|开发|实现|新增|创建|补齐|处理|现有|当前|本地|命令行版|命令行|入口|脚本|运行|执行|写入到|写入|输出到|导出到|导出|保存到|生成文件|生成|文件|功能|逻辑|问题|数据|笔记|记录|清单|标题|标签|联系人|字幕|条目|内容|结果|书签|订单|日程|账目|档案|数组|文本|文档|文章|菜单|菜谱|商品|目录|行|的|和|与|及|并|\bnode(?:\.exe)?\b|\btsx\b|\bnpm\b|\bpnpm\b|\byarn\b|\brun\b|\bcli\b|\bexport\b|\boutput\b|\bwrite\b|\bto\b|\bfix\b)/gi, '')
      .replace(/[\s，,。；;：:（）()\[\]【】`"'《》「」<>、._\-/\\]+/g, '');

  if (req.kind === 'immutability_preserve_data') {
    const res = stripCleanTokens(
      stripped.replace(/(?:不得改动|不能改动|不要改动|不改动|不得修改|不能修改|不要修改|不修改|不得改变|不能改变|不改变|别动|不要动|不动|保留|保护|原笔记|原件|原文件|原数据|原来的数据|原有数据|源文件|原输入|原数组|原列表|原始|输入|不变|无损|完整)/gi, ''),
    );
    return res.length === 0;
  }
  if (req.kind === 'idempotency_no_duplicate') {
    const res = stripCleanTokens(
      stripped.replace(/(?:不能|不得|不要|禁止|避免|不允许|确保|不产生|去除|去掉|移除|消除|清理|过滤|去重|重复导出|重复生成|重复提交|重复输出|重复项|重复记录|重复行|重复|两份|多份|多次生成|幂等|只保留一份|唯一)/gi, ''),
    );
    return res.length === 0;
  }
  if (req.kind === 'filter_or_constraint' && BLANK_CLAUSE_RE.test(normClause)) {
    const res = stripCleanTokens(
      stripped.replace(/(?:过滤掉|过滤|去除|去掉|移除|排除|剔除|清除|清理|忽略|跳过|不要|不能|不得|禁止|不包含|不含|空白标题|空白标签|空白项|空白行|空白姓名|空白名称|空白记录|空白字符串|空白串|空白值|空白|空标题|空标签|空项|空行|空串|空名称|空姓名|空记录|空值|空字符串|空元素)/gi, ''),
    );
    return res.length === 0;
  }
  if (/^(?:保持原顺序|保持原有顺序|保持顺序|按原顺序|原顺序输出|顺序不变|保留原序|keep\s+order|preserve\s+order)$/i.test(normClause)) {
    return true;
  }
  if (req.kind === 'functional_goal' && contract) {
    const mentionsEntryOrOut =
      eps.some((e) => (e.scriptRelPath && normClause.includes(e.scriptRelPath.replace(/\\/g, '/'))) || (e.rawSpec && normClause.includes(e.rawSpec.replace(/\\/g, '/')))) ||
      outs.some((o) => normClause.includes(String(o).replace(/\\/g, '/')));
    if (!mentionsEntryOrOut) return false;
    return stripCleanTokens(stripped).length === 0;
  }
  return false;
}

function runTraceBasedAntiHardcodeCheck({
  root,
  entry,
  frozenFiles,
  traceEntries,
  declaredOutputTargets = [],
  reqs = [],
  contract = null,
  allReqsDeterministic = false,
}) {
  const requiredArgs = Array.isArray(entry.fixedArgs) ? entry.fixedArgs : Array.isArray(entry.subcommandArgs) ? entry.subcommandArgs : [];
  const okTrace = (traceEntries || []).find(
    (t) => t && t.exitCode === 0 && argvMatchesRequiredArgs(t.argv, requiredArgs) && (t.stdout?.trim() || (t.writtenFiles || []).length > 0),
  );
  if (!okTrace) return { status: 'unverified', reason: 'NO_SUCCESS_TRACE_FOR_ANTI_HARDCODE' };
  const allFrozenRels = Object.keys(frozenFiles || {});
  const entryInside = resolveInside(root, entry.scriptRelPath);
  if (!entryInside || allFrozenRels.length === 0) {
    return { status: 'unverified', reason: 'ENTRY_OUT_OF_BOUNDS_OR_EMPTY' };
  }
  const copyPlan = selectSandboxCopyFileSet({
    root,
    frozenFiles,
    focusRelPaths: [entry.scriptRelPath, ...(declaredOutputTargets || [])].filter(Boolean),
  });

  const spec = deriveDeterministicCleaningSpec(reqs, contract);
  const origArgv = Array.isArray(okTrace.argv) ? okTrace.argv : [];
  const nextArgv = [...origArgv];
  let mutatedInput = false;
  let nextStdin = undefined;
  let probeForEval = null;
  const freshTokens = ['__anti_hc_alpha__', '__anti_hc_beta__'];
  const buildMutatedJsonPayload = (parsed) => {
    if (Array.isArray(parsed) && parsed.length > 0) {
      if (parsed.every((x) => typeof x === 'string')) {
        const raw = [
          ...(spec.filterBlank ? ['  ', ''] : []),
          freshTokens[0],
          ...(spec.dedup ? [freshTokens[0]] : []),
          freshTokens[1],
        ];
        return { serialized: JSON.stringify(raw), probe: { id: 'anti-hardcode', raw, shape: 'string_array' } };
      }
      if (parsed.every((x) => x && typeof x === 'object' && !Array.isArray(x))) {
        const tpl = parsed.find((o) => Object.values(o).some((v) => typeof v === 'string' && v.trim())) || parsed[0];
        const field = OBJ_TEXT_FIELDS.find((k) => typeof tpl[k] === 'string') || Object.keys(tpl).find((k) => typeof tpl[k] === 'string');
        if (field) {
          const mk = (v, idx) => buildDistinctProbeObject(tpl, field, v, `AHC-${idx}`, 9000 + idx);
          const raw = [
            ...(spec.filterBlank ? [mk('   ', 0)] : []),
            mk(freshTokens[0], 1),
            ...(spec.dedup ? [mk(freshTokens[0], 1)] : []),
            mk(freshTokens[1], 2),
          ];
          return { serialized: JSON.stringify(raw), probe: { id: 'anti-hardcode', raw, shape: 'object_array', primaryField: field } };
        }
      }
    }
    return null;
  };

  for (let i = 0; i < nextArgv.length; i++) {
    const a = String(nextArgv[i] || '').trim();
    if (a.startsWith('[') && a.endsWith(']')) {
      try {
        const mut = buildMutatedJsonPayload(JSON.parse(a));
        if (mut) {
          nextArgv[i] = mut.serialized;
          probeForEval = mut.probe;
          mutatedInput = true;
        }
      } catch {}
    }
  }
  if (!mutatedInput && okTrace.stdinPreview && okTrace.stdinPreview.trim()) {
    try {
      const mut = buildMutatedJsonPayload(JSON.parse(okTrace.stdinPreview.trim()));
      if (mut) {
        nextStdin = mut.serialized;
        probeForEval = mut.probe;
        mutatedInput = true;
      }
    } catch {
      const rawLines = [...(spec.filterBlank ? ['  '] : []), freshTokens[0], ...(spec.dedup ? [freshTokens[0]] : []), freshTokens[1]].join('\n') + '\n';
      nextStdin = rawLines;
      probeForEval = { id: 'anti-hardcode', raw: rawLines, shape: 'lines_text' };
      mutatedInput = true;
    }
  }

  const sb = mkdtempSync(join(tmpdir(), 'studio-antihc-'));
  const sbNodeModules = join(sb, 'node_modules');
  let junctionMounted = false;
  const sbCopyPolicy = loadTrustedProjectExclusions(root);
  const sbCopyRootReal = realpathSafe(root);
  try {
    for (const rel of copyPlan.files) {
      const check = inspectSafeProjectEntry(root, sbCopyRootReal, rel, sbCopyPolicy);
      const dIn = resolveInside(sb, rel);
      if (!check.allowed || !check.lst?.isFile() || !dIn) continue;
      mkdirSync(dirname(dIn.abs), { recursive: true });
      copyFileSync(check.abs, dIn.abs);
    }
    const srcNodeModules = join(root, 'node_modules');
    if (existsSync(srcNodeModules) && !existsSync(sbNodeModules)) {
      symlinkSync(srcNodeModules, sbNodeModules, 'junction');
      junctionMounted = true;
    }
    const realSb = realpathSafe(sb);

    const staleSentinel = `__STUDIO_AHC_STALE_${randomUUID()}__`;
    const targetOutAbs = [];
    const targetOutSet = new Set();
    const addTargetOut = (absPath) => {
      const norm = absPath.replace(/\\/g, '/').toLowerCase();
      if (targetOutSet.has(norm)) return;
      targetOutSet.add(norm);
      mkdirSync(dirname(absPath), { recursive: true });
      writeFileSync(absPath, staleSentinel, 'utf8');
      targetOutAbs.push(absPath);
    };
    for (const dt of declaredOutputTargets || []) {
      const dtIn = resolveInside(realSb, dt);
      if (dtIn) addTargetOut(dtIn.abs);
    }

    const writtenPathNorms = new Set((okTrace.writtenFiles || []).map((w) => normalizePathForScan(w.path)));
    const outputArgIndices = new Set();
    for (let i = 0; i < nextArgv.length; i++) {
      const rawA = String(nextArgv[i] || '').trim();
      const eqOut = /^(--(?:output|out|dest|to)|-o)=(.+)$/i.exec(rawA);
      const prevA = i > 0 ? String(nextArgv[i - 1] || '').trim() : '';
      const isOutFlagVal = IO_OUTPUT_FLAG_RE.test(prevA);
      const valPath = eqOut ? eqOut[2].replace(/^['"]|['"]$/g, '') : rawA;
      if (!valPath || (!eqOut && rawA.startsWith('-'))) continue;
      const valNorm = normalizePathForScan(valPath);
      const valRelNorm = normalizeEntryRelPath(valPath).toLowerCase();
      const matchesWritten =
        Boolean(eqOut) ||
        isOutFlagVal ||
        writtenPathNorms.has(valNorm) ||
        (valRelNorm && [...writtenPathNorms].some((wp) => wp === valNorm || wp.endsWith('/' + valRelNorm)));
      if (matchesWritten) {
        outputArgIndices.add(i);
        const insideRel = resolveInside(realSb, normalizeEntryRelPath(valPath));
        const ext = /\.[a-z0-9]{1,8}$/i.exec(valPath)?.[0] || '.json';
        const sbOutAbs = insideRel ? insideRel.abs : join(realSb, `__studio_antihc_out_${i}${ext}`);
        nextArgv[i] = eqOut ? `${eqOut[1]}=${sbOutAbs}` : sbOutAbs;
        addTargetOut(sbOutAbs);
      }
    }

    if (!mutatedInput && Array.isArray(okTrace.inputFilesPreview) && okTrace.inputFilesPreview.length > 0) {
      for (let i = 0; i < nextArgv.length; i++) {
        if (outputArgIndices.has(i)) continue;
        const rawA = String(nextArgv[i] || '').trim();
        const eqIn = /^(--(?:input|in|file|src|from)|-i)=(.+)$/i.exec(rawA);
        const a = eqIn ? eqIn[2].replace(/^['"]|['"]$/g, '') : rawA;
        if (!a || (!eqIn && rawA.startsWith('-')) || !/[\\/.]/.test(a)) continue;
        if (requiredArgs.includes(rawA)) continue;
        const origExt = /\.[a-z0-9]{1,8}$/i.exec(a)?.[0] || '.json';
        const freshFile = join(realSb, `__studio_antihc_in_${i}${origExt}`);
        try {
          const mut = buildMutatedJsonPayload(JSON.parse(okTrace.inputFilesPreview[0].trim()));
          if (mut) {
            writeFileSync(freshFile, mut.serialized, 'utf8');
            probeForEval = mut.probe;
          } else {
            const raw = [...(spec.filterBlank ? ['  ', ''] : []), freshTokens[0], ...(spec.dedup ? [freshTokens[0]] : []), freshTokens[1]];
            writeFileSync(freshFile, JSON.stringify(raw), 'utf8');
            probeForEval = { id: 'anti-hardcode', raw, shape: 'string_array' };
          }
        } catch {
          const rawLines = [...(spec.filterBlank ? ['  '] : []), freshTokens[0], ...(spec.dedup ? [freshTokens[0]] : []), freshTokens[1]].join('\n') + '\n';
          writeFileSync(freshFile, rawLines, 'utf8');
          probeForEval = { id: 'anti-hardcode', raw: rawLines, shape: 'lines_text' };
        }
        nextArgv[i] = eqIn ? `${eqIn[1]}=${freshFile}` : freshFile;
        mutatedInput = true;
        break;
      }
    }
    if (!mutatedInput) {
      return { status: 'unverified', reason: 'UNABLE_TO_CONSTRUCT_ALTERNATE_INPUT' };
    }

    const nodePrefix = supportsNodePermissionFlag() ? ['--permission', '--allow-fs-read=*', `--allow-fs-write=${realSb}`] : [];
    for (const ra of entry.runtimeArgs || []) {
      if (SAFE_NODE_RUNTIME_FLAG_RE.test(ra) && !nodePrefix.includes(ra)) nodePrefix.push(ra);
    }
    if (/\.ts$/i.test(entryInside.rel) && !nodePrefix.includes('--experimental-strip-types')) nodePrefix.push('--experimental-strip-types');
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;
    const run = spawnSync(process.execPath, [...nodePrefix, entryInside.rel, ...nextArgv], {
      cwd: realSb,
      env,
      input: nextStdin,
      encoding: 'utf8',
      windowsHide: true,
      timeout: 8_000,
    });
    const fileOutputs = [];
    for (const outAbs of targetOutAbs) {
      if (existsSync(outAbs)) {
        const txt = readFileSync(outAbs, 'utf8');
        if (txt.includes(staleSentinel)) {
          return {
            status: 'failed',
            code: 'ENTRYPOINT_OUTPUT_MISSING_OR_STALE',
            reason: `指定入口 ${entry.rawSpec} 未更新声明的输出目标文件`,
          };
        }
        fileOutputs.push(txt);
      } else {
        return {
          status: 'failed',
          code: 'ENTRYPOINT_OUTPUT_MISSING_OR_STALE',
          reason: `指定入口 ${entry.rawSpec} 未写出声明的输出目标文件`,
        };
      }
    }
    const primaryObserved = fileOutputs.length > 0 ? fileOutputs[0] : (run.stdout || '').trim();
    if (run.status !== 0) {
      return {
        status: 'failed',
        code: 'ENTRYPOINT_NON_ZERO_EXIT',
        reason: `指定入口 ${entry.rawSpec} 在替换为新载荷后退出码非 0 (${run.status ?? 1})`,
        probes: [{ probeId: 'anti-hardcode', command: ['node', entryInside.rel, ...nextArgv], exitCode: run.status ?? 1, observedOutputPreview: primaryObserved.slice(0, 400), ok: false }],
      };
    }

    if (allReqsDeterministic && probeForEval) {
      const ev = evaluateEntrypointProbeOutput({
        probe: probeForEval,
        rawOutput: primaryObserved,
        reqs,
        spec,
        inputImmutableOk: true,
        outputFreshOk: true,
      });
      if (!ev.ok) {
        return {
          status: 'failed',
          code: ev.failures[0]?.code || 'ENTRYPOINT_BEHAVIOR_FAILED',
          reason: `指定入口 ${entry.rawSpec} 替换新载荷后的输出未通过完整期望核验: ${ev.failures.map((f) => f.detail).join('；')}`,
          probes: [{ probeId: 'anti-hardcode', command: ['node', entryInside.rel, ...nextArgv], exitCode: run.status ?? 0, observedOutputPreview: primaryObserved.slice(0, 400), ok: false, failures: ev.failures }],
        };
      }
      return { status: 'passed' };
    }

    const origPrimaryOut = (okTrace.writtenFiles?.[0]?.preview || okTrace.stdout || '').trim();
    const extracted = extractItemsFromObservedOutput(primaryObserved);
    const matchesFreshCaseInsensitive = freshTokens.every((t) => primaryObserved.toLowerCase().includes(t.toLowerCase()));
    const dirtyBlankInCustom = spec.filterBlank && extracted.ok && runtimeValueContainsBlankString(extracted.items);
    const dirtyDupInCustom = spec.dedup && extracted.ok && runtimeArrayHasExactNonBlankDuplicate(extracted.items);
    if (
      !extracted.ok ||
      extracted.errorEnvelope ||
      extracted.metadataMismatch ||
      dirtyBlankInCustom ||
      dirtyDupInCustom ||
      (origPrimaryOut && primaryObserved.trim() === origPrimaryOut) ||
      !matchesFreshCaseInsensitive
    ) {
      return {
        status: 'failed',
        code: dirtyBlankInCustom
          ? 'ENTRYPOINT_STILL_CONTAINS_BLANK'
          : dirtyDupInCustom
            ? 'ENTRYPOINT_STILL_CONTAINS_DUPLICATE'
            : 'ENTRYPOINT_HARDCODED_CONSTANT_OUTPUT',
        reason: `指定入口 ${entry.rawSpec} 在替换为新载荷后未正确清洗或反映新输入内容 (actual=${primaryObserved.slice(0, 120)})`,
        probes: [{ probeId: 'anti-hardcode', command: ['node', entryInside.rel, ...nextArgv], exitCode: run.status ?? 1, observedOutputPreview: primaryObserved.slice(0, 400), ok: false }],
      };
    }
    return { status: 'passed' };
  } finally {
    if (junctionMounted) safeUnmountSandboxJunction(sbNodeModules);
    if (!existsSync(sbNodeModules)) {
      try { rmSync(sb, { recursive: true, force: true }); } catch {}
    }
  }
}

function runAutonomousEntrypointSandboxProbe({
  root,
  entry,
  ioContract,
  frozenFiles,
  executedTestSources,
  declaredOutputTargets = [],
  reqs,
  contract = null,
  readOnly = false,
}) {
  const allFrozenRels = Object.keys(frozenFiles || {});
  if (allFrozenRels.length === 0) {
    return { status: 'unverified', code: 'ENTRYPOINT_SANDBOX_LIMIT', reason: '冻结文件清单为空' };
  }
  const copyPlan = selectSandboxCopyFileSet({
    root,
    frozenFiles,
    focusRelPaths: [
      entry.scriptRelPath,
      ioContract?.declaredInputFile,
      ioContract?.declaredOutputFile,
      ...(declaredOutputTargets || []),
    ].filter(Boolean),
  });
  if (readOnly && !supportsNodePermissionFlag()) {
    return { status: 'unverified', code: 'ENTRYPOINT_READONLY_SANDBOX_UNAVAILABLE', reason: '只读模式缺少内核写锁权限，无法安全自动补测指定入口' };
  }

  const rootHashesBefore = collectProjectSourceHashes(root);
  const sb = mkdtempSync(join(tmpdir(), 'studio-entry-probe-'));
  const sbNodeModules = join(sb, 'node_modules');
  let junctionMounted = false;

  const sbCopyPolicy = loadTrustedProjectExclusions(root);
  const sbCopyRootReal = realpathSafe(root);
  try {
    for (const rel of copyPlan.files) {
      const check = inspectSafeProjectEntry(root, sbCopyRootReal, rel, sbCopyPolicy);
      const dIn = resolveInside(sb, rel);
      if (!check.allowed || !check.lst?.isFile() || !dIn) continue;
      mkdirSync(dirname(dIn.abs), { recursive: true });
      copyFileSync(check.abs, dIn.abs);
    }
    const srcNodeModules = join(root, 'node_modules');
    if (existsSync(srcNodeModules) && !existsSync(sbNodeModules)) {
      symlinkSync(srcNodeModules, sbNodeModules, 'junction');
      junctionMounted = true;
    }

    const realSb = realpathSafe(sb);
    const spec = deriveDeterministicCleaningSpec(reqs, contract);
    const seed = extractDomainSeedsForEntrypoint(root, executedTestSources, ioContract);
    const probes = buildComprehensiveEntrypointProbes(seed, ioContract, spec);
    const hasDedupReq = spec.dedup;
    const usePerm = supportsNodePermissionFlag();
    const isTs = /\.ts$/i.test(entry.scriptRelPath);
    const fixedEntryArgs = Array.isArray(entry.fixedArgs)
      ? [...entry.fixedArgs]
      : Array.isArray(entry.subcommandArgs)
        ? [...entry.subcommandArgs]
        : [];
    const argTemplate = Array.isArray(entry.argTemplate) ? entry.argTemplate : [];
    const hasTemplateIoSlots = argTemplate.some(
      (t) => t.kind === 'placeholder' || t.kind === 'io_input_flag' || t.kind === 'io_output_flag' || t.kind === 'positional_data',
    );

    const probeRecords = [];
    const observedOutputsForUniq = [];
    const staleSentinel = `__STUDIO_STALE_SENTINEL_${randomUUID()}__`;
    let observedLinesTextFormat = false;

    for (const probe of probes) {
      const sbBeforeSnap = collectProjectSourceHashes(realSb);
      let stdinPayload = undefined;
      let inputFileAbs = null;
      let inputFileShaBefore = null;
      let expectedOutputFileAbs = null;
      const declaredTargetAbsList = [];
      for (const t of declaredOutputTargets || []) {
        const dtInside = resolveInside(realSb, t);
        if (!dtInside) {
          return { status: 'unverified', code: 'UNSAFE_OUTPUT_TARGET_PATH', reason: `声明输出目标越界: ${t}` };
        }
        declaredTargetAbsList.push(dtInside.abs);
      }

      for (const dt of declaredTargetAbsList) {
        mkdirSync(dirname(dt), { recursive: true });
        writeFileSync(dt, staleSentinel, 'utf8');
      }

      let probeInputArgVal = null;
      const probeFileExt = ioContract.inputFormat === 'csv' ? '.csv' : probe.shape === 'lines_text' ? '.txt' : '.json';
      if (ioContract.inputChannel === 'argv_json') {
        probeInputArgVal = probe.serialized;
      } else if (ioContract.inputChannel === 'stdin') {
        stdinPayload = probe.serialized;
      } else if (ioContract.inputChannel === 'argv_file' || ioContract.inputChannel === 'flag_file') {
        inputFileAbs = join(realSb, `__studio_probe_in_${probe.id}${probeFileExt}`);
        writeFileSync(inputFileAbs, probe.serialized, 'utf8');
        inputFileShaBefore = sha256File(inputFileAbs);
        probeInputArgVal = inputFileAbs;
      } else if (ioContract.inputChannel === 'fixed_file' && ioContract.fixedInputRelPath) {
        const inInside = resolveInside(realSb, ioContract.fixedInputRelPath);
        if (!inInside) {
          return { status: 'unverified', code: 'UNSAFE_PATH_TRAVERSAL', reason: `入口固定输入路径越界: ${ioContract.fixedInputRelPath}` };
        }
        inputFileAbs = inInside.abs;
        mkdirSync(dirname(inputFileAbs), { recursive: true });
        writeFileSync(inputFileAbs, probe.serialized, 'utf8');
        inputFileShaBefore = sha256File(inputFileAbs);
      }

      if (ioContract.outputChannel === 'argv_file' || ioContract.outputChannel === 'flag_file') {
        expectedOutputFileAbs = declaredTargetAbsList[0] || join(realSb, `__studio_probe_out_${probe.id}${probeFileExt}`);
        if (!declaredTargetAbsList.length) rmSync(expectedOutputFileAbs, { force: true });
      } else if (ioContract.outputChannel === 'fixed_file' && ioContract.fixedOutputRelPath) {
        const outInside = resolveInside(realSb, ioContract.fixedOutputRelPath);
        if (!outInside) {
          return { status: 'unverified', code: 'UNSAFE_PATH_TRAVERSAL', reason: `入口固定输出路径越界: ${ioContract.fixedOutputRelPath}` };
        }
        expectedOutputFileAbs = declaredTargetAbsList[0] || outInside.abs;
        if (!declaredTargetAbsList.length) {
          mkdirSync(dirname(expectedOutputFileAbs), { recursive: true });
          writeFileSync(expectedOutputFileAbs, staleSentinel, 'utf8');
        }
      } else if (declaredTargetAbsList.length > 0) {
        expectedOutputFileAbs = declaredTargetAbsList[0];
      }

      let cliArgs = [];
      if (hasTemplateIoSlots) {
        let inputPlaced = false;
        let outputPlaced = false;
        let positionalDataIdx = 0;
        for (const slot of argTemplate) {
          if (slot.kind === 'fixed') {
            cliArgs.push(slot.value);
          } else if (slot.kind === 'io_input_flag') {
            if (probeInputArgVal !== null) {
              if (slot.inlineEquals) cliArgs.push(`${slot.flag}=${probeInputArgVal}`);
              else cliArgs.push(slot.flag, probeInputArgVal);
              inputPlaced = true;
            }
          } else if (slot.kind === 'io_output_flag') {
            if (expectedOutputFileAbs) {
              if (slot.inlineEquals) cliArgs.push(`${slot.flag}=${expectedOutputFileAbs}`);
              else cliArgs.push(slot.flag, expectedOutputFileAbs);
              outputPlaced = true;
            }
          } else if (slot.kind === 'placeholder') {
            if (slot.role === 'output' && expectedOutputFileAbs && !outputPlaced) {
              cliArgs.push(expectedOutputFileAbs);
              outputPlaced = true;
            } else if (probeInputArgVal !== null && !inputPlaced) {
              cliArgs.push(probeInputArgVal);
              inputPlaced = true;
            } else if (expectedOutputFileAbs && !outputPlaced) {
              cliArgs.push(expectedOutputFileAbs);
              outputPlaced = true;
            }
          } else if (slot.kind === 'positional_data') {
            const isDeclaredOut = (declaredOutputTargets || []).includes(slot.value);
            if (isDeclaredOut && expectedOutputFileAbs && !outputPlaced) {
              cliArgs.push(expectedOutputFileAbs);
              outputPlaced = true;
            } else if (positionalDataIdx === 0 && probeInputArgVal !== null && !inputPlaced) {
              cliArgs.push(probeInputArgVal);
              inputPlaced = true;
            } else if (expectedOutputFileAbs && !outputPlaced) {
              cliArgs.push(expectedOutputFileAbs);
              outputPlaced = true;
            }
            positionalDataIdx++;
          }
        }
        if (!inputPlaced && probeInputArgVal !== null) {
          if (ioContract.inputChannel === 'flag_file' && ioContract.inputFlagName) {
            cliArgs.push(ioContract.inputFlagName, probeInputArgVal);
          } else {
            cliArgs.push(probeInputArgVal);
          }
        }
        if (!outputPlaced && (ioContract.outputChannel === 'argv_file' || ioContract.outputChannel === 'flag_file') && expectedOutputFileAbs) {
          if (ioContract.outputChannel === 'flag_file' && ioContract.outputFlagName) {
            cliArgs.push(ioContract.outputFlagName, expectedOutputFileAbs);
          } else {
            cliArgs.push(expectedOutputFileAbs);
          }
        }
      } else {
        cliArgs = [...fixedEntryArgs];
        if (probeInputArgVal !== null) {
          if (ioContract.inputChannel === 'flag_file' && ioContract.inputFlagName) {
            cliArgs.push(ioContract.inputFlagName, probeInputArgVal);
          } else {
            cliArgs.push(probeInputArgVal);
          }
        }
        if ((ioContract.outputChannel === 'argv_file' || ioContract.outputChannel === 'flag_file') && expectedOutputFileAbs) {
          if (ioContract.outputChannel === 'flag_file' && ioContract.outputFlagName) {
            cliArgs.push(ioContract.outputFlagName, expectedOutputFileAbs);
          } else if (
            ioContract.inputChannel === 'argv_file' &&
            Number.isInteger(ioContract.outputArgIndex) &&
            Number.isInteger(ioContract.inputArgIndex) &&
            ioContract.outputArgIndex < ioContract.inputArgIndex
          ) {
            cliArgs.splice(fixedEntryArgs.length, 0, expectedOutputFileAbs);
          } else {
            cliArgs.push(expectedOutputFileAbs);
          }
        }
      }

      const nodePrefix = [];
      if (usePerm) {
        nodePrefix.push('--permission', '--allow-fs-read=*', `--allow-fs-write=${realSb}`);
      }
      for (const ra of entry.runtimeArgs || []) {
        if (SAFE_NODE_RUNTIME_FLAG_RE.test(ra) && !nodePrefix.includes(ra)) nodePrefix.push(ra);
      }
      if (isTs && !nodePrefix.includes('--experimental-strip-types')) nodePrefix.push('--experimental-strip-types');
      const fullArgs = [...nodePrefix, entry.scriptRelPath, ...cliArgs];

      const execOnce = () => {
        const env = { ...process.env };
        delete env.NODE_TEST_CONTEXT;
        return spawnSync(process.execPath, fullArgs, {
          cwd: realSb,
          env,
          input: stdinPayload,
          encoding: 'utf8',
          windowsHide: true,
          timeout: 8_000,
        });
      };

      const run1 = execOnce();
      if (run1.status !== 0 || run1.error) {
        probeRecords.push({
          probeId: probe.id,
          command: ['node', ...(entry.runtimeArgs || []), entry.scriptRelPath, ...cliArgs],
          exitCode: run1.status ?? 1,
          stdout: scrubText(run1.stdout || '').slice(0, 1000),
          stderr: scrubText(run1.stderr || '').slice(0, 1000),
          expectedItems: probe.expectedItems,
          ok: false,
          failures: [{ reqId: 'ALL', code: 'ENTRYPOINT_NON_ZERO_EXIT', detail: `指定入口退出码非 0 (${run1.status ?? 1})` }],
        });
        continue;
      }

      if (hasDedupReq && expectedOutputFileAbs) {
        const run2 = execOnce();
        if (run2.status !== 0 || run2.error) {
          probeRecords.push({
            probeId: probe.id,
            command: ['node', ...(entry.runtimeArgs || []), entry.scriptRelPath, ...cliArgs],
            exitCode: run2.status ?? 1,
            expectedItems: probe.expectedItems,
            ok: false,
            failures: [{ reqId: 'ALL', code: 'ENTRYPOINT_REPEAT_RUN_FAILED', detail: '指定入口重复触发第二次运行失败' }],
          });
          continue;
        }
      }

      let inputImmutableOk = true;
      if (inputFileAbs && inputFileShaBefore) {
        if (!existsSync(inputFileAbs) || sha256File(inputFileAbs) !== inputFileShaBefore) {
          inputImmutableOk = false;
        }
      }
      const sbAfterSnap = collectProjectSourceHashes(realSb);
      const sbDiff = diffHashMaps(sbBeforeSnap, sbAfterSnap);
      const allowedOutRelSet = new Set([
        ...(declaredOutputTargets || []).map((x) => normalizeEntryRelPath(x)),
        ...(ioContract.fixedOutputRelPath ? [normalizeEntryRelPath(ioContract.fixedOutputRelPath)] : []),
      ]);
      const unexpectedMutations = sbDiff.drifted.filter((p) => {
        if (p.startsWith('__studio_probe_')) return false;
        if (allowedOutRelSet.has(p)) return false;
        if (expectedOutputFileAbs && resolveInside(realSb, p)?.abs === expectedOutputFileAbs) return false;
        return true;
      });
      if (unexpectedMutations.length > 0) inputImmutableOk = false;

      let outputFreshOk = true;
      let rawOutput = run1.stdout || '';
      if (expectedOutputFileAbs) {
        if (!existsSync(expectedOutputFileAbs)) {
          outputFreshOk = false;
          rawOutput = '';
        } else {
          const content = readFileSync(expectedOutputFileAbs, 'utf8');
          if (content === staleSentinel || content.includes(staleSentinel)) {
            outputFreshOk = false;
          }
          rawOutput = content;
        }
      }
      const extraTargetFailures = [];
      for (const dt of declaredTargetAbsList) {
        if (!existsSync(dt) || readFileSync(dt, 'utf8').includes(staleSentinel)) {
          outputFreshOk = false;
        } else if (dt !== expectedOutputFileAbs) {
          const dtEval = evaluateEntrypointProbeOutput({
            probe,
            rawOutput: readFileSync(dt, 'utf8'),
            reqs,
            spec,
            inputImmutableOk,
            outputFreshOk: true,
          });
          if (!dtEval.ok) extraTargetFailures.push(...dtEval.failures);
        }
      }

      const evalRes = evaluateEntrypointProbeOutput({
        probe,
        rawOutput,
        reqs,
        spec,
        inputImmutableOk,
        outputFreshOk,
        observedLinesTextFormat,
      });
      if (evalRes.extractedFormat === 'lines_text') observedLinesTextFormat = true;
      const mergedFailures = [...evalRes.failures, ...extraTargetFailures];
      const probeOk = evalRes.ok && extraTargetFailures.length === 0;
      if (probeOk) observedOutputsForUniq.push({ expectedKey: canonicalKeyOfItem(probe.expectedItems), observed: rawOutput.trim() });
      probeRecords.push({
        probeId: probe.id,
        category: probe.category || 'synthetic',
        ...(probe.sampleSource ? { sampleSource: probe.sampleSource } : {}),
        command: ['node', ...(entry.runtimeArgs || []), entry.scriptRelPath, ...cliArgs],
        exitCode: run1.status ?? 0,
        inputImmutableOk,
        outputFreshOk,
        expectedItems: probe.expectedItems,
        observedOutputPreview: scrubText(rawOutput).slice(0, 1200),
        outputFileSha256: expectedOutputFileAbs && existsSync(expectedOutputFileAbs) ? sha256File(expectedOutputFileAbs) : null,
        ok: probeOk,
        failures: mergedFailures,
      });
    }

    const rootHashesAfter = collectProjectSourceHashes(root);
    const rootDrift = diffHashMaps(rootHashesBefore, rootHashesAfter);
    if (rootDrift.drifted.length > 0) {
      return { status: 'failed', code: 'ENTRYPOINT_PROBE_MUTATED_ORIGINAL_PROJECT', drifted: rootDrift.drifted, probes: probeRecords };
    }

    const failedProbes = probeRecords.filter((p) => !p.ok);
    if (failedProbes.length > 0) {
      return {
        status: 'failed',
        code: 'ENTRYPOINT_BEHAVIOR_FAILED',
        reason: `指定入口 ${entry.rawSpec} 实测未满足需求条款 (${failedProbes.flatMap((p) => (p.failures || []).map((f) => f.code)).join(', ')})`,
        probes: probeRecords,
        failedReqIds: [...new Set(failedProbes.flatMap((p) => (p.failures || []).map((f) => f.reqId)).filter((x) => x !== 'ALL'))],
      };
    }

    for (let i = 0; i < observedOutputsForUniq.length; i++) {
      for (let j = i + 1; j < observedOutputsForUniq.length; j++) {
        if (
          observedOutputsForUniq[i].expectedKey !== observedOutputsForUniq[j].expectedKey &&
          observedOutputsForUniq[i].observed === observedOutputsForUniq[j].observed
        ) {
          return {
            status: 'failed',
            code: 'ENTRYPOINT_HARDCODED_CONSTANT_OUTPUT',
            reason: `指定入口 ${entry.rawSpec} 对期望不同的两组输入产出完全相同结果，疑似硬编码输出`,
            probes: probeRecords,
          };
        }
      }
    }

    return {
      status: 'verified',
      verificationSource: 'autonomous_sandbox_probe',
      ioContract: {
        inputChannel: ioContract.inputChannel,
        outputChannel: ioContract.outputChannel,
        inputFormat: ioContract.inputFormat,
      },
      probes: probeRecords,
    };
  } catch (err) {
    return {
      status: 'unverified',
      code: 'ENTRYPOINT_PROBE_RUNTIME_ERROR',
      reason: err instanceof Error ? err.message : String(err),
    };
  } finally {
    if (junctionMounted) safeUnmountSandboxJunction(sbNodeModules);
    if (!existsSync(sbNodeModules)) {
      try { rmSync(sb, { recursive: true, force: true }); } catch {}
    }
  }
}

function resolveEntrypointOutputTargets(entry, declaredEntrypoints, declaredOutputTargets, plainRequest) {
  const inlineOuts = Array.isArray(entry?.inlineOutputTargets) ? entry.inlineOutputTargets : [];
  if (!Array.isArray(declaredOutputTargets) || declaredOutputTargets.length === 0) return [...new Set(inlineOuts)];
  if (!Array.isArray(declaredEntrypoints) || declaredEntrypoints.length <= 1) {
    return [...new Set([...declaredOutputTargets, ...inlineOuts])];
  }
  const inlineOwnerByTarget = new Map();
  for (const ep of declaredEntrypoints) {
    for (const io of ep.inlineOutputTargets || []) {
      if (!inlineOwnerByTarget.has(io)) inlineOwnerByTarget.set(io, ep.id);
    }
  }
  const normText = String(plainRequest || '').replace(/\\/g, '/');
  const entryPositions = declaredEntrypoints
    .map((e, idx) => ({
      id: e.id,
      pos: Number.isInteger(e.spanStart)
        ? e.spanStart
        : normText.indexOf(String(e.rawSpec || e.scriptRelPath || '').replace(/\\/g, '/')) >= 0
          ? normText.indexOf(String(e.rawSpec || e.scriptRelPath || '').replace(/\\/g, '/'))
          : idx * 1000,
    }))
    .sort((a, b) => a.pos - b.pos);
  const owned = [...inlineOuts];
  for (const target of declaredOutputTargets) {
    if (inlineOwnerByTarget.has(target)) {
      if (inlineOwnerByTarget.get(target) === entry.id) owned.push(target);
      continue;
    }
    const normTarget = String(target).replace(/\\/g, '/');
    let tPos = normText.indexOf(normTarget);
    if (tPos < 0) tPos = normText.indexOf(`./${normTarget}`);
    if (tPos < 0) continue;
    let owner = entryPositions[0];
    for (const ep of entryPositions) {
      if (ep.pos <= tPos) owner = ep;
    }
    if (owner && owner.id === entry.id) owned.push(target);
  }
  return [...new Set(owned)];
}

function verifyEntrypointCounterfactualReintroductionInSandbox({
  root,
  taskId,
  contract,
  passDoc,
  firstFailDoc,
  executedTestSources,
  reqs,
}) {
  const snapshot = firstFailDoc?.sourceSnapshot;
  if (!snapshot || typeof snapshot !== 'object' || Object.keys(snapshot).length === 0) {
    return { verified: false, reason: 'NO_FIRST_FAILURE_SOURCE_SNAPSHOT' };
  }
  const curFrozen = passDoc?.frozenFiles || {};
  const priorFrozenKeySet = Array.isArray(firstFailDoc?.frozenFileKeys) && firstFailDoc.frozenFileKeys.length > 0
    ? new Set(firstFailDoc.frozenFileKeys)
    : new Set(Object.keys(snapshot));
  const executedTestSet = new Set((passDoc?.executedTestFiles || []).map((x) => normalizeEntryRelPath(x)));
  const isTestRel = (rel) => TEST_FILE_RE.test(rel) || executedTestSet.has(normalizeEntryRelPath(rel));
  const addedBusinessRels = Object.keys(curFrozen).filter((rel) => !isTestRel(rel) && !priorFrozenKeySet.has(rel));
  const hasNonTestDiff =
    addedBusinessRels.length > 0 ||
    Object.entries(snapshot).some(([rel, oldContent]) => {
      if (isTestRel(rel)) return false;
      const cur = join(root, rel);
      return !existsSync(cur) || readFileSync(cur, 'utf8') !== oldContent;
    });
  if (!hasNonTestDiff) {
    return { verified: false, reason: 'NO_SOURCE_DIFF_FROM_FIRST_FAILURE' };
  }

  const sb = mkdtempSync(join(tmpdir(), 'studio-entry-reintro-'));
  const sbNodeModules = join(sb, 'node_modules');
  let junctionMounted = false;
  try {
    copyProjectToIsolatedSandbox(root, sb);
    const srcNodeModules = join(root, 'node_modules');
    if (existsSync(srcNodeModules) && !existsSync(sbNodeModules)) {
      symlinkSync(srcNodeModules, sbNodeModules, 'junction');
      junctionMounted = true;
    }
    for (const rel of addedBusinessRels) {
      const dstAdded = resolveInside(sb, rel);
      if (dstAdded && existsSync(dstAdded.abs)) rmSync(dstAdded.abs, { force: true });
    }
    for (const [rel, oldContent] of Object.entries(snapshot)) {
      if (isTestRel(rel)) continue;
      const dstInside = resolveInside(sb, rel);
      if (!dstInside) continue;
      mkdirSync(dirname(dstInside.abs), { recursive: true });
      writeFileSync(dstInside.abs, oldContent, 'utf8');
    }

    let remappedCommand = passDoc?.command;
    if (Array.isArray(passDoc?.command) && passDoc.command.length >= 1) {
      const normRootLower = root.replace(/\\/g, '/').toLowerCase();
      const mappedArgs = passDoc.command.slice(1).map((arg) => {
        const s = String(arg);
        const sNorm = s.replace(/\\/g, '/');
        if (sNorm.toLowerCase().startsWith(normRootLower + '/') || sNorm.toLowerCase() === normRootLower) {
          return join(sb, relative(root, s));
        }
        return s;
      });
      remappedCommand = [passDoc.command[0], ...mappedArgs];
      const env = { ...process.env };
      delete env.NODE_TEST_CONTEXT;
      const testRun = spawnCommandCrossPlatform(passDoc.command[0], mappedArgs, {
        cwd: sb,
        env,
        encoding: 'utf8',
        windowsHide: true,
        timeout: 15_000,
      });
      if (testRun.status !== 0 && !testRun.error) {
        return {
          verified: true,
          blockedBy: 'test_suite',
          reintroducedExitCode: testRun.status ?? 1,
          checkedAt: new Date().toISOString(),
        };
      }
    }

    const sbAudit = join(sb, '.audit');
    mkdirSync(sbAudit, { recursive: true });
    const reintroHashes = collectProjectSourceHashes(sb);
    const reintroRes = verifyDeclaredEntrypoints({
      root: sb,
      auditDir: sbAudit,
      taskId,
      contract: { ...contract, readOnly: false },
      passDoc: { ...passDoc, command: remappedCommand, frozenFiles: reintroHashes },
      executedTestSources,
      reqs,
      allowAutoEntrypointProbe: true,
      skipCounterfactualCheck: true,
    });
    if (!reintroRes.ok && reintroRes.code === 'DELIVERY_ENTRYPOINT_FAILED') {
      return {
        verified: true,
        blockedBy: 'entrypoint_gate',
        reintroducedCode: reintroRes.code,
        reintroducedReason: reintroRes.reason,
        checkedAt: new Date().toISOString(),
      };
    }
    return {
      verified: false,
      reason: reintroRes.ok
        ? 'REINTRODUCED_OLD_ENTRYPOINT_DEFECT_UNEXPECTEDLY_PASSED'
        : `REINTRODUCED_CHECK_INCONCLUSIVE:${reintroRes.code}`,
    };
  } finally {
    if (junctionMounted) safeUnmountSandboxJunction(sbNodeModules);
    if (!existsSync(sbNodeModules)) {
      try { rmSync(sb, { recursive: true, force: true }); } catch {}
    }
  }
}

export function verifyDeclaredEntrypoints({
  root,
  auditDir,
  taskId,
  contract,
  passDoc,
  executedTestSources = [],
  reqs = [],
  allowAutoEntrypointProbe = true,
  skipCounterfactualCheck = false,
}) {
  const declared = Array.isArray(contract?.declaredEntrypoints) ? contract.declaredEntrypoints : [];
  if (declared.length === 0) {
    return { ok: true, code: 'NO_DECLARED_ENTRYPOINTS', results: [] };
  }

  const declaredOutputTargets = Array.isArray(contract?.declaredOutputTargets) ? contract.declaredOutputTargets : [];
  const allReqsDeterministic = (reqs || []).every((r) => isClauseDeterministicallyAutoProbable(r, contract));
  const evidencePath = join(auditDir, `entrypoint-evidence-${taskId}.json`);
  const results = [];
  const failedEntries = [];
  const unverifiedEntries = [];

  for (const entry of declared) {
    if (entry.kind === 'unresolved_command') {
      const r = {
        entryId: entry.id,
        rawSpec: entry.rawSpec,
        scriptRelPath: null,
        status: 'unverified',
        code: entry.unparseableReason || 'ENTRYPOINT_UNRESOLVED_OR_UNVERIFIED',
        reason: `需求显式声明了命令行入口但无法可靠解析执行: ${entry.rawSpec}`,
      };
      results.push(r);
      unverifiedEntries.push(r);
      continue;
    }
    if (entry.pathOutOfBounds) {
      const r = {
        entryId: entry.id,
        rawSpec: entry.rawSpec,
        scriptRelPath: entry.scriptRelPath || null,
        status: 'failed',
        code: 'ENTRYPOINT_PATH_OUT_OF_BOUNDS',
        reason: `显式指定的交付入口越出项目目录边界: ${entry.rawSpec}`,
      };
      results.push(r);
      failedEntries.push(r);
      continue;
    }
    const entryInside = entry.scriptRelPath ? resolveInside(root, entry.scriptRelPath) : null;
    const existsNow = entry.scriptRelPath
      ? Boolean(entryInside && safeIsFile(entryInside.abs))
      : Boolean(entry.existsInProject);
    if (!existsNow) {
      const r = {
        entryId: entry.id,
        rawSpec: entry.rawSpec,
        scriptRelPath: entry.scriptRelPath || null,
        status: 'failed',
        code: 'ENTRYPOINT_MISSING',
        reason: `显式指定的交付入口不存在: ${entry.rawSpec}`,
      };
      results.push(r);
      failedEntries.push(r);
      continue;
    }

    const requiredArgs = Array.isArray(entry.fixedArgs)
      ? entry.fixedArgs
      : Array.isArray(entry.subcommandArgs)
        ? entry.subcommandArgs
        : [];
    const entryTargets = resolveEntrypointOutputTargets(entry, declared, declaredOutputTargets, contract?.plainRequest || '');
    const ioContract = inspectEntrypointIoContract(root, entry);
    let testSuiteResult = null;
    if (entry.kind === 'node_script' && entryInside) {
      testSuiteResult = runScriptLevelMutationProbe({
        root,
        passDoc,
        frozenFiles: passDoc.frozenFiles,
        targetScriptRel: entryInside.rel,
        requiredArgs,
        declaredOutputTargets: entryTargets,
        fixedInputRelPath: ioContract.fixedInputRelPath || null,
        reqs,
      });
    }

    if (testSuiteResult && testSuiteResult.requiredArgsCallFailed) {
      const r = {
        entryId: entry.id,
        rawSpec: entry.rawSpec,
        scriptRelPath: entryInside?.rel || entry.scriptRelPath,
        status: 'failed',
        code: 'ENTRYPOINT_REQUIRED_ARGS_CALL_FAILED',
        reason: `指定入口 ${entry.rawSpec} 带指定参数调用均返回非 0 退出码 (${testSuiteResult.reason})`,
      };
      results.push(r);
      failedEntries.push(r);
      continue;
    }

    if (testSuiteResult && testSuiteResult.declaredOutputNotWritten) {
      const r = {
        entryId: entry.id,
        rawSpec: entry.rawSpec,
        scriptRelPath: entryInside?.rel || entry.scriptRelPath,
        status: 'failed',
        code: 'ENTRYPOINT_OUTPUT_MISSING_OR_STALE',
        reason: `指定入口 ${entry.rawSpec} 未实际写出声明的输出目标文件 (${testSuiteResult.reason})`,
      };
      results.push(r);
      failedEntries.push(r);
      continue;
    }

    if (testSuiteResult && testSuiteResult.invokedCount > 0 && testSuiteResult.ok) {
      let antiHardcodeFailed = null;
      let antiHardcodeUnverified = null;
      let extraProbes = [];
      if (allowAutoEntrypointProbe && allReqsDeterministic && ioContract.safeToAutoProbe) {
        const probeRes = runAutonomousEntrypointSandboxProbe({
          root,
          entry,
          ioContract,
          frozenFiles: passDoc.frozenFiles,
          executedTestSources,
          declaredOutputTargets: entryTargets,
          reqs,
          contract,
          readOnly: Boolean(contract.readOnly),
        });
        if (probeRes.status === 'failed') {
          antiHardcodeFailed = probeRes;
        } else if (probeRes.status === 'verified') {
          extraProbes = probeRes.probes || [];
        } else if (probeRes.status === 'unverified') {
          antiHardcodeUnverified = probeRes;
        }
      } else if (allowAutoEntrypointProbe && entry.kind === 'node_script') {
        const hcCheck = runTraceBasedAntiHardcodeCheck({
          root,
          entry,
          frozenFiles: passDoc.frozenFiles,
          traceEntries: testSuiteResult.traceEntries,
          declaredOutputTargets: entryTargets,
          reqs,
          contract,
          allReqsDeterministic,
        });
        if (hcCheck.status === 'failed') {
          antiHardcodeFailed = hcCheck;
        } else if (hcCheck.status === 'unverified') {
          antiHardcodeUnverified = hcCheck;
        }
      }
      if (antiHardcodeFailed) {
        const r = {
          entryId: entry.id,
          rawSpec: entry.rawSpec,
          scriptRelPath: entryInside?.rel || entry.scriptRelPath,
          status: 'failed',
          code: antiHardcodeFailed.code || 'ENTRYPOINT_BEHAVIOR_FAILED',
          reason: antiHardcodeFailed.reason || `指定入口 ${entry.rawSpec} 未通过抗硬编码/输出目标核验`,
          probes: antiHardcodeFailed.probes || [],
        };
        results.push(r);
        failedEntries.push(r);
        continue;
      }
      if (antiHardcodeUnverified) {
        const r = {
          entryId: entry.id,
          rawSpec: entry.rawSpec,
          scriptRelPath: entryInside?.rel || entry.scriptRelPath,
          status: 'unverified',
          code: antiHardcodeUnverified.code || 'ENTRYPOINT_ANTI_HARDCODE_UNVERIFIED',
          reason: antiHardcodeUnverified.reason || `指定入口 ${entry.rawSpec} 无法完成抗硬编码复核`,
        };
        results.push(r);
        unverifiedEntries.push(r);
        continue;
      }
      results.push({
        entryId: entry.id,
        rawSpec: entry.rawSpec,
        scriptRelPath: entryInside?.rel || entry.scriptRelPath,
        status: 'verified',
        verificationSource: 'test_suite_verified_with_mutation',
        invokedCountInTests: testSuiteResult.invokedCount,
        requiredArgsVerified: requiredArgs,
        probes: extraProbes,
      });
      continue;
    }

    if (testSuiteResult && testSuiteResult.skipWriteSurvived) {
      const r = {
        entryId: entry.id,
        rawSpec: entry.rawSpec,
        scriptRelPath: entryInside?.rel || entry.scriptRelPath,
        status: 'failed',
        code: 'ENTRYPOINT_STALE_OR_WRONG_OUTPUT_FILE_UNDETECTED',
        reason: `测试在指定入口 ${entry.rawSpec} 未写出正确目标文件时依然通过，疑似沿用旧制品或未核验输出文件`,
      };
      results.push(r);
      failedEntries.push(r);
      continue;
    }

    if (!allowAutoEntrypointProbe) {
      const r = {
        entryId: entry.id,
        rawSpec: entry.rawSpec,
        scriptRelPath: entryInside?.rel || entry.scriptRelPath,
        status: 'unverified',
        code: 'ENTRYPOINT_AUTO_PROBE_DISALLOWED',
        reason: `指定入口 ${entry.rawSpec} 未被测试覆盖，且当前权限策略禁止自动补测`,
      };
      results.push(r);
      unverifiedEntries.push(r);
      continue;
    }

    if (!ioContract.safeToAutoProbe) {
      const r = {
        entryId: entry.id,
        rawSpec: entry.rawSpec,
        scriptRelPath: entryInside?.rel || entry.scriptRelPath,
        status: 'unverified',
        code: 'ENTRYPOINT_UNSAFE_OR_UNKNOWN_CONTRACT',
        unsafeReasons: ioContract.unsafeReasons,
        reason: `指定入口 ${entry.rawSpec} 未被测试覆盖，且无法安全自动补测 (${(ioContract.unsafeReasons || []).join(', ')})`,
      };
      results.push(r);
      unverifiedEntries.push(r);
      continue;
    }

    const unprobableReqs = (reqs || []).filter((r) => !isClauseDeterministicallyAutoProbable(r, contract));
    const coveredByTestReqs = new Set(
      testSuiteResult && testSuiteResult.invokedCount > 0
        ? (reqs || []).map((r) => r.id).filter((id) => !(testSuiteResult.unverifiedReqIds || []).includes(id))
        : [],
    );
    const missingCustomReqs = unprobableReqs.filter((r) => !coveredByTestReqs.has(r.id));
    if (missingCustomReqs.length > 0) {
      const r = {
        entryId: entry.id,
        rawSpec: entry.rawSpec,
        scriptRelPath: entryInside?.rel || entry.scriptRelPath,
        status: 'unverified',
        code: 'ENTRYPOINT_CUSTOM_BEHAVIOR_REQUIRES_ENTRYPOINT_TEST',
        unverifiedReqIds: missingCustomReqs.map((x) => x.id),
        reason: `指定入口 ${entry.rawSpec} 包含自定义业务条款 (${missingCustomReqs.map((x) => x.id).join(', ')})，且未被测试直接调用断言，严禁盲判通过`,
      };
      results.push(r);
      unverifiedEntries.push(r);
      continue;
    }

    const autoProbe = runAutonomousEntrypointSandboxProbe({
      root,
      entry,
      ioContract,
      frozenFiles: passDoc.frozenFiles,
      executedTestSources,
      declaredOutputTargets: entryTargets,
      reqs,
      contract,
      readOnly: Boolean(contract.readOnly),
    });

    if (autoProbe.status === 'verified') {
      results.push({
        entryId: entry.id,
        rawSpec: entry.rawSpec,
        scriptRelPath: entry.scriptRelPath,
        status: 'verified',
        verificationSource: 'autonomous_sandbox_probe',
        requiredArgsVerified: requiredArgs,
        ioContract: autoProbe.ioContract,
        probes: autoProbe.probes,
      });
    } else if (autoProbe.status === 'failed') {
      const r = {
        entryId: entry.id,
        rawSpec: entry.rawSpec,
        scriptRelPath: entry.scriptRelPath,
        status: 'failed',
        code: autoProbe.code || 'ENTRYPOINT_BEHAVIOR_FAILED',
        reason: autoProbe.reason || `指定入口 ${entry.rawSpec} 实测未满足需求`,
        probes: autoProbe.probes || [],
        failedReqIds: autoProbe.failedReqIds || [],
      };
      results.push(r);
      failedEntries.push(r);
    } else {
      const r = {
        entryId: entry.id,
        rawSpec: entry.rawSpec,
        scriptRelPath: entry.scriptRelPath,
        status: 'unverified',
        code: autoProbe.code || 'ENTRYPOINT_UNVERIFIED',
        reason: autoProbe.reason || `指定入口 ${entry.rawSpec} 无法完成验证`,
      };
      results.push(r);
      unverifiedEntries.push(r);
    }
  }

  let counterfactualReintroduction = null;
  const firstFailPath = join(auditDir, `first-failure-${taskId}.json`);
  const firstEntryFailPath = join(auditDir, `first-entrypoint-failure-${taskId}.json`);
  const activeEntryFailPath = existsSync(firstEntryFailPath) ? firstEntryFailPath : firstFailPath;
  if (
    !skipCounterfactualCheck &&
    failedEntries.length === 0 &&
    unverifiedEntries.length === 0 &&
    !contract.readOnly &&
    existsSync(activeEntryFailPath)
  ) {
    let firstFailDoc = null;
    try {
      firstFailDoc = JSON.parse(readFileSync(activeEntryFailPath, 'utf8'));
    } catch (err) {
      const cfFail = {
        entryId: 'COUNTERFACTUAL',
        rawSpec: declared.map((d) => d.rawSpec).join(', '),
        scriptRelPath: null,
        status: 'failed',
        code: 'DELIVERY_COUNTERFACTUAL_REINTRODUCTION_NOT_BLOCKED',
        reason: `入口首败记录损坏无法执行反事实重引入校验: ${err instanceof Error ? err.message : String(err)}`,
      };
      results.push(cfFail);
      failedEntries.push(cfFail);
    }
    if (firstFailDoc && firstFailDoc.entrypointFailure === true) {
      try {
        counterfactualReintroduction = verifyEntrypointCounterfactualReintroductionInSandbox({
          root,
          taskId,
          contract,
          passDoc,
          firstFailDoc,
          executedTestSources,
          reqs,
        });
      } catch (err) {
        counterfactualReintroduction = {
          verified: false,
          reason: `COUNTERFACTUAL_SANDBOX_ERROR:${err instanceof Error ? err.message : String(err)}`,
        };
      }
      if (!counterfactualReintroduction?.verified) {
        const cfFail = {
          entryId: 'COUNTERFACTUAL',
          rawSpec: declared.map((d) => d.rawSpec).join(', '),
          scriptRelPath: null,
          status: 'failed',
          code: 'DELIVERY_COUNTERFACTUAL_REINTRODUCTION_NOT_BLOCKED',
          reason: `反事实重引入修前旧入口代码未能被当前验收门禁可靠拦截 (${counterfactualReintroduction?.reason || 'UNKNOWN'})，拒绝签发合格`,
        };
        results.push(cfFail);
        failedEntries.push(cfFail);
      }
    }
  }

  const evidenceDoc = {
    schema: 2,
    ok: failedEntries.length === 0 && unverifiedEntries.length === 0,
    taskId,
    contractRevision: contract.revision || 1,
    manifestSha256: passDoc.manifestSha256,
    recordedAt: new Date().toISOString(),
    declaredEntrypointsCount: declared.length,
    declaredOutputTargets,
    counterfactualReintroduction,
    results,
  };
  atomicWriteJson(evidencePath, evidenceDoc);

  if (failedEntries.length > 0) {
    if (!contract.readOnly && (!existsSync(firstEntryFailPath) || !existsSync(firstFailPath))) {
      const f0 = failedEntries[0];
      const p0 = Array.isArray(f0.probes) ? f0.probes.find((p) => !p.ok) || f0.probes[0] : null;
      const failPayload = {
        ok: false,
        taskId,
        failureKey: `entrypoint:${f0.scriptRelPath || f0.rawSpec}`,
        entrypointFailure: true,
        capturedAt: new Date().toISOString(),
        command: p0?.command || ['node', f0.scriptRelPath || f0.rawSpec],
        exitCode: p0?.exitCode && p0.exitCode !== 0 ? p0.exitCode : 1,
        stdout: p0?.observedOutputPreview || '',
        stderr: f0.reason || f0.code,
        failedEntrypoints: failedEntries.map((x) => ({ entryId: x.entryId, rawSpec: x.rawSpec, code: x.code, reason: x.reason })),
        failedTestFiles: [],
        failedCaseNames: [],
        frozenManifestSha256: passDoc.manifestSha256,
        frozenFileKeys: Object.keys(passDoc.frozenFiles || {}),
        sourceSnapshot: captureSmallSourceContents(root, passDoc.frozenFiles),
      };
      if (!existsSync(firstEntryFailPath)) atomicWriteJson(firstEntryFailPath, failPayload);
      if (!existsSync(firstFailPath)) atomicWriteJson(firstFailPath, failPayload);
    }
    return {
      ok: false,
      code: 'DELIVERY_ENTRYPOINT_FAILED',
      evidencePath,
      results,
      failedEntries,
      unverifiedEntries,
      counterfactualReintroduction,
      reason: `显式指定的用户交付入口实测未通过: ${failedEntries.map((x) => `${x.rawSpec}(${x.code})`).join('；')}`,
    };
  }

  if (unverifiedEntries.length > 0) {
    return {
      ok: false,
      code: 'DELIVERY_ENTRYPOINT_UNVERIFIED',
      evidencePath,
      results,
      failedEntries: [],
      unverifiedEntries,
      counterfactualReintroduction,
      reason: `显式指定的用户交付入口缺少可验证证据或无法安全补测: ${unverifiedEntries.map((x) => `${x.rawSpec}(${x.code})`).join('；')}`,
    };
  }

  return {
    ok: true,
    code: 'ENTRYPOINTS_VERIFIED',
    evidencePath,
    counterfactualReintroduction,
    results,
  };
}

function isValidExplicitEvidenceFile(fullPath, expectedTaskId, expectedManifestSha256, expectedRevision) {
  if (!safeIsFile(fullPath)) return false;
  try {
    const st = statSync(fullPath);
    if (st.size === 0) return false;
    const validateJsonDoc = (doc) => {
      if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return false;
      if (doc.ok !== true || doc.invalidatedByLaterFailure === true) return false;
      if (!expectedTaskId || String(doc.taskId || '') !== String(expectedTaskId)) return false;
      if (!expectedManifestSha256 || String(doc.manifestSha256 || '') !== String(expectedManifestSha256)) return false;
      if (doc.contractRevision !== undefined && expectedRevision && Number(doc.contractRevision) !== Number(expectedRevision)) {
        return false;
      }
      return true;
    };
    if (/\.json$/i.test(fullPath)) {
      return validateJsonDoc(JSON.parse(readFileSync(fullPath, 'utf8')));
    }
    const sidecarCandidates = [`${fullPath}.meta.json`, `${fullPath}.json`];
    for (const sc of sidecarCandidates) {
      if (safeIsFile(sc)) {
        const meta = JSON.parse(readFileSync(sc, 'utf8'));
        if (validateJsonDoc(meta) && (!meta.targetSha256 || String(meta.targetSha256).toLowerCase() === sha256File(fullPath))) {
          return true;
        }
      }
    }
    return false;
  } catch {
    return false;
  }
}

export function verifyDeliveryBundleIntegrity({
  bundleDir,
  manifestPath,
  requirePureLf = false,
  minFileCount = 1,
  forbiddenNames = ['.audit', '.git', 'private-signing', '.ssh', '.gnupg', 'secrets'],
}) {
  if (!bundleDir || !manifestPath) throw new Error('BUNDLE_VERIFY_ARGS_REQUIRED');
  if (!Number.isInteger(minFileCount) || minFileCount < 1) {
    return { ok: false, code: 'BUNDLE_INVALID_MIN_FILE_COUNT', minFileCount };
  }
  const root = resolve(bundleDir);
  const mPath = resolve(manifestPath);
  if (!existsSync(root) || !statSync(root).isDirectory()) {
    return { ok: false, code: 'BUNDLE_DIR_MISSING', bundleDir: root };
  }
  if (!safeIsFile(mPath)) {
    return { ok: false, code: 'BUNDLE_MANIFEST_MISSING', manifestPath: mPath };
  }
  let manifest;
  try {
    manifest = JSON.parse(readFileSync(mPath, 'utf8'));
  } catch {
    return { ok: false, code: 'BUNDLE_MANIFEST_CORRUPT_JSON', manifestPath: mPath };
  }
  const expectedFiles = manifest?.files && typeof manifest.files === 'object' && !Array.isArray(manifest.files) ? manifest.files : null;
  if (!expectedFiles || Object.keys(expectedFiles).length === 0) {
    return { ok: false, code: 'BUNDLE_MANIFEST_EMPTY_FILES' };
  }

  const actualFiles = {};
  const crlfFiles = [];
  const forbiddenFound = [];
  const symlinksFound = [];
  const emptyDirsFound = [];
  const forbidSet = new Set((forbiddenNames || []).map((n) => String(n).toLowerCase()));
  const walk = (dir) => {
    const ents = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    if (dir !== root && ents.length === 0) {
      emptyDirsFound.push(relative(root, dir).replace(/\\/g, '/'));
    }
    for (const ent of ents) {
      const full = join(dir, ent.name);
      const rel = relative(root, full).replace(/\\/g, '/');
      if (forbidSet.has(ent.name.toLowerCase()) || BUILT_IN_PRIVATE_PATH_RES.some((re) => re.test(rel.toLowerCase()))) {
        forbiddenFound.push(rel);
        continue;
      }
      const lst = lstatSync(full);
      if (lst.isSymbolicLink()) {
        symlinksFound.push(rel);
        continue;
      }
      if (lst.isDirectory()) walk(full);
      else if (lst.isFile()) {
        const buf = readFileSync(full);
        const isBinary = buf.includes(0x00);
        if (requirePureLf && !isBinary && buf.includes(0x0d)) crlfFiles.push(rel);
        actualFiles[rel] = createHash('sha256').update(buf).digest('hex');
      }
    }
  };
  walk(root);

  const actualCount = Object.keys(actualFiles).length;
  if (actualCount === 0 || actualCount < minFileCount) {
    return {
      ok: false,
      code: 'BUNDLE_EMPTY_OR_INCOMPLETE',
      actualFileCount: actualCount,
      expectedFileCount: Object.keys(expectedFiles).length,
      missingFiles: Object.keys(expectedFiles).filter((k) => !Object.hasOwn(actualFiles, k)),
    };
  }
  const expectedKeys = Object.keys(expectedFiles);
  const actualKeys = Object.keys(actualFiles);
  const missingFiles = expectedKeys.filter((k) => !Object.hasOwn(actualFiles, k));
  const extraFiles = actualKeys.filter((k) => !Object.hasOwn(expectedFiles, k));
  const hashMismatches = expectedKeys
    .filter((k) => Object.hasOwn(actualFiles, k) && actualFiles[k] !== expectedFiles[k])
    .map((k) => ({ path: k, expected: expectedFiles[k], actual: actualFiles[k] }));
  const actualTreeSha256 = sha256Text(JSON.stringify(actualFiles));
  const expectedTreeSha256 = manifest.pluginTreeSha256 || sha256Text(JSON.stringify(expectedFiles));
  const treeHashMatches = actualTreeSha256 === expectedTreeSha256;
  const countMatches = manifest.fileCount === undefined || Number(manifest.fileCount) === actualCount;

  const ok =
    forbiddenFound.length === 0 &&
    symlinksFound.length === 0 &&
    emptyDirsFound.length === 0 &&
    crlfFiles.length === 0 &&
    missingFiles.length === 0 &&
    extraFiles.length === 0 &&
    hashMismatches.length === 0 &&
    treeHashMatches &&
    countMatches;

  return {
    ok,
    code: ok ? 'BUNDLE_INTEGRITY_VERIFIED' : 'BUNDLE_INTEGRITY_MISMATCH',
    actualFileCount: actualCount,
    expectedFileCount: expectedKeys.length,
    actualTreeSha256,
    expectedTreeSha256,
    treeHashMatches,
    missingFiles,
    extraFiles,
    hashMismatches,
    crlfFiles,
    forbiddenFound,
    symlinksFound,
    emptyDirsFound,
  };
}

const IGNORED_META_NUM_KEY_RE = /^(?:id|.*Id|version|ver|timestamp|ts|createdAt|updatedAt|page|pageSize|index|idx|line|row|seq|statusCode|code)$/i;
const IGNORED_LIMIT_CONFIG_KEY_RE = /(?:limit|cap|max|min|threshold|bound|ceiling|floor)/i;

function extractAllFiniteNumbersFromValue(val, out = [], depth = 0, excludeKeyRe = IGNORED_META_NUM_KEY_RE) {
  if (depth > 4 || out.length >= 64) return out;
  if (typeof val === 'number' && Number.isFinite(val)) {
    out.push(val);
  } else if (Array.isArray(val)) {
    for (const x of val) extractAllFiniteNumbersFromValue(x, out, depth + 1, excludeKeyRe);
  } else if (val && typeof val === 'object') {
    for (const [k, v] of Object.entries(val)) {
      if (excludeKeyRe && excludeKeyRe.test(k)) continue;
      extractAllFiniteNumbersFromValue(v, out, depth + 1, excludeKeyRe);
    }
  }
  return out;
}

function extractAllBooleansFromValue(val, out = [], depth = 0) {
  if (depth > 4 || out.length >= 32) return out;
  if (typeof val === 'boolean') {
    out.push(val);
  } else if (Array.isArray(val)) {
    for (const x of val) extractAllBooleansFromValue(x, out, depth + 1);
  } else if (val && typeof val === 'object') {
    for (const v of Object.values(val)) extractAllBooleansFromValue(v, out, depth + 1);
  }
  return out;
}

function collectV8UncoveredBranches(covDir, origPathByRel) {
  const uncovered = [];
  if (!existsSync(covDir)) return uncovered;
  const targetNormMap = new Map();
  for (const [rel, absPath] of origPathByRel.entries()) {
    targetNormMap.set(pathToFileURL(realpathSafe(absPath)).href.toLowerCase(), rel);
    targetNormMap.set(pathToFileURL(absPath).href.toLowerCase(), rel);
  }
  let files = [];
  try {
    files = readdirSync(covDir).filter((f) => f.endsWith('.json'));
  } catch {
    return uncovered;
  }
  const seenKey = new Set();
  for (const f of files) {
    try {
      const data = JSON.parse(readFileSync(join(covDir, f), 'utf8'));
      for (const script of data.result || []) {
        const rel = targetNormMap.get(String(script.url || '').toLowerCase());
        if (!rel) continue;
        const absPath = origPathByRel.get(rel);
        const srcText = absPath && existsSync(absPath) ? readFileSync(absPath, 'utf8') : '';
        for (const fn of script.functions || []) {
          if (!fn.isBlockCoverage || !Array.isArray(fn.ranges)) continue;
          const fnExecuted = fn.ranges.some((r) => r.count > 0);
          if (!fnExecuted) continue;
          for (const r of fn.ranges) {
            if (r.count !== 0) continue;
            const snippet = srcText.slice(r.startOffset, r.endOffset).trim();
            if (snippet.length < 4 || /^[\s{}();,]+$/.test(snippet)) continue;
            const context = srcText.slice(Math.max(0, r.startOffset - 120), Math.min(srcText.length, r.endOffset + 40));
            const key = `${rel}:${r.startOffset}-${r.endOffset}`;
            if (seenKey.has(key)) continue;
            seenKey.add(key);
            uncovered.push({ rel, fnName: fn.functionName || '(anonymous)', startOffset: r.startOffset, endOffset: r.endOffset, snippet: snippet.slice(0, 120), context: context.slice(0, 220) });
          }
        }
      }
    } catch {}
  }
  return uncovered;
}

function mapTraceCallsToTestCases(traceCalls, executedTestSources, root) {
  const allFacts = [];
  for (const rawSrc of executedTestSources || []) {
    const clean = stripCommentsAndTestTitles(rawSrc);
    const { outputAssertions } = extractOutputAssertionFacts(clean, root, rawSrc);
    allFacts.push(...outputAssertions);
  }
  const mapByCallId = new Map();
  for (const c of traceCalls) {
    const matched = new Set();
    const cArgsJson = JSON.stringify(c.argsBefore || []);
    for (const f of allFacts) {
      if (!f.caseName) continue;
      const fnMatches = !f.callee || f.callee === c.fnName || f.callee.endsWith(`.${c.fnName}`) || c.fnName === 'default';
      if (!fnMatches) continue;
      if (Array.isArray(f.parsedArgs) && f.parsedArgs.length > 0 && JSON.stringify(f.parsedArgs) === cArgsJson) {
        matched.add(f.caseName);
      }
    }
    if (matched.size === 0) {
      for (const f of allFacts) {
        if (!f.caseName) continue;
        const fnMatches = !f.callee || f.callee === c.fnName || f.callee.endsWith(`.${c.fnName}`) || c.fnName === 'default';
        if (!fnMatches) continue;
        if (f.parsedArgs.length === 0 && c.argsBefore.length === 0) {
          matched.add(f.caseName);
        } else if (f.boundInput && c.argsBefore.length > 0) {
          const firstVal = c.argsBefore[0];
          if (typeof firstVal === 'number') {
            const numBoundaryRe = new RegExp(`(?<![\\d.])${escapeRegExp(String(firstVal))}(?![\\d.])`);
            if (numBoundaryRe.test(f.boundInput)) matched.add(f.caseName);
          } else if (typeof firstVal === 'string' && f.boundInput.includes(firstVal)) {
            matched.add(f.caseName);
          }
        }
      }
    }
    mapByCallId.set(c.callId, [...matched]);
  }
  return mapByCallId;
}

function detectUnitScaleFactor(allAssertedCalls, allAnalyzed) {
  const baseDim = allAnalyzed.flatMap((a) => a.ruleDimensions).find((d) => d.type === 'base_tier');
  if (!baseDim || !baseDim.baseLimit || !baseDim.baseValue) return null;
  const numericSingleCalls = allAssertedCalls.filter(
    (c) => !c.threw && Array.isArray(c.argsBefore) && c.argsBefore.length === 1 && typeof c.argsBefore[0] === 'number' && typeof c.returnVal === 'number' && c.argsBefore[0] > 0,
  );
  if (numericSingleCalls.length < 2) return null;
  const minRet = Math.min(...numericSingleCalls.map((c) => c.returnVal));
  const baseCandidates = numericSingleCalls.filter((c) => Math.abs(c.returnVal - minRet) <= 1e-6);
  const anchorCall = [...baseCandidates].sort((a, b) => b.argsBefore[0] - a.argsBefore[0])[0];
  const inScale = anchorCall.argsBefore[0] / baseDim.baseLimit;
  const outScale = anchorCall.returnVal / baseDim.baseValue;
  const niceScales = [10, 60, 100, 1000, 3600];
  const validIn = Math.abs(inScale - 1) < 1e-6 || niceScales.some((s) => Math.abs(inScale - s) < 1e-6);
  const validOut = Math.abs(outScale - 1) < 1e-6 || niceScales.some((s) => Math.abs(outScale - s) < 1e-6);
  if (validIn && validOut && (Math.abs(inScale - 1) > 1e-6 || Math.abs(outScale - 1) > 1e-6)) {
    return { inScale, outScale };
  }
  return null;
}

const BASE_AMOUNT_TOKENS = new Set([
  'amount', 'price', 'cost', 'subtotal', 'total', 'sum', 'fee', 'fare', 'principal', 'balance', 'money', 'pay', 'payable',
  'order', 'bill', 'base', 'salary', 'income', 'revenue', 'value', 'amt', 'yuan', 'cents', 'ticket', 'original', 'gross',
  'net', 'budget', 'premium', 'deposit', 'tuition', 'rent', 'loan', 'room', 'charge', 'payment',
]);
const METRIC_TOKENS = new Set([
  'age', 'year', 'years', 'yr', 'yrs', 'hour', 'hours', 'hr', 'hrs', 'min', 'mins', 'minute', 'minutes', 'sec', 'secs',
  'second', 'seconds', 'day', 'days', 'month', 'months', 'week', 'weeks', 'time', 'before', 'after', 'until', 'since',
  'deadline', 'start', 'checkin', 'checkout', 'weight', 'kg', 'gram', 'grams', 'mass', 'dist', 'distance', 'km', 'mile',
  'miles', 'qty', 'quantity', 'count', 'num', 'size', 'len', 'length', 'score', 'point', 'points', 'credit', 'grade',
  'rank', 'temp', 'speed', 'duration', 'stay', 'overstay', 'period', 'term', 'floor', 'height',
]);
const FLAG_CAMEL_PREFIX_RE = /^(?:is|has|can|use|enable|allow)(?:[A-Z]|_)/;
const FLAG_KEYWORD_TOKENS = new Set([
  'vip', 'svip', 'member', 'membership', 'premium', 'plus', 'pro', 'tier', 'level', 'role', 'status', 'mode', 'kind',
  'plan', 'urgent', 'express', 'rush', 'holiday', 'weekend', 'night', 'remote', 'student', 'senior', 'elder', 'child',
  'adult', 'guest', 'normal', 'coupon', 'promo', 'flag', 'identity', 'category', 'type',
]);
const CONFIG_BOOL_TOKENS = new Set(['round', 'rounded', 'cents', 'strict', 'debug', 'verbose', 'format', 'formatted', 'log', 'silent', 'dry']);
const ENUM_NORMAL_VAL_RE =
  /^(?:(?:non|not|no)[-_]?(?:vip|svip|member|plus|pro|premium|student|senior|elder|staff|employee|express|urgent|rush|weekend|holiday|night|remote)\b|(?:normal|regular|standard|std|guest|basic|default|none|weekday|plain|ordinary)(?:$|[-_])|普通|非)/i;
const ENUM_PRIV_VAL_RE =
  /(?:vip|svip|member|plus|pro|premium|gold|platinum|diamond|student|senior|elder|staff|employee|express|urgent|rush|weekend|holiday|night|remote|loyal|new[-_]?user|old[-_]?user|会员|尊享|贵宾|学生|老人|长者|老用户|老客|新用户|新客|员工|周末|节假日|夜间|加急|偏远)/i;
const NON_FLAG_FIELD_TOKENS = new Set([
  'id', 'no', 'num', 'code', 'reason', 'note', 'memo', 'desc', 'description', 'key', 'name', 'title', 'url', 'currency', 'ccy', 'lang', 'locale', 'sn', 'ref',
]);

function splitIdentTokens(name) {
  const raw = String(name || '').trim();
  if (!raw) return [];
  return raw
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .split(/[^A-Za-z0-9\u4e00-\u9fa5]+/)
    .map((t) => t.toLowerCase())
    .filter(Boolean);
}

function classifyEnumFlagString(str) {
  const s = String(str || '').trim();
  if (!s) return 'unknown';
  if (ENUM_NORMAL_VAL_RE.test(s)) return 'normal';
  if (ENUM_PRIV_VAL_RE.test(s)) return 'privileged';
  return 'unknown';
}

function isFlagParamName(name) {
  const raw = String(name || '').trim();
  if (!raw) return false;
  const tokens = splitIdentTokens(raw);
  if (tokens.some((t) => CONFIG_BOOL_TOKENS.has(t))) return false;
  if (FLAG_CAMEL_PREFIX_RE.test(raw)) return true;
  if (tokens.some((t) => FLAG_KEYWORD_TOKENS.has(t))) {
    if (tokens.includes('id') || tokens.includes('reason') || tokens.includes('key') || tokens.includes('name')) return false;
    return true;
  }
  return false;
}

function findTopLevelChar(str, targetCh) {
  let depth = 0;
  let quote = '';
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (quote) {
      if (ch === '\\' && i + 1 < str.length) {
        i++;
        continue;
      }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    else if (ch === targetCh && depth === 0) return i;
  }
  return -1;
}

function parseSimpleLiteralDefault(rhs) {
  const s = String(rhs || '').trim();
  if (s === 'false') return false;
  if (s === 'true') return true;
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return Number(s);
  const strM = /^(['"])([^'"]*)\1$/.exec(s);
  if (strM) return strM[2];
  return undefined;
}

function splitTopLevelParams(paramListStr) {
  const parts = [];
  let cur = '';
  let depth = 0;
  let quote = '';
  for (let i = 0; i < paramListStr.length; i++) {
    const ch = paramListStr[i];
    if (quote) {
      cur += ch;
      if (ch === '\\' && i + 1 < paramListStr.length) {
        cur += paramListStr[++i];
      } else if (ch === quote) {
        quote = '';
      }
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    else if (ch === ',' && depth === 0) {
      parts.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

function extractFunctionParamSignature(sourceCode, fnName) {
  const clean = stripCommentsAndTestTitles(String(sourceCode || ''));
  let targetName = fnName && fnName.includes('.') ? fnName.split('.').pop() : fnName;
  if (targetName === 'default') {
    const defRef = /\b(?:export\s+default|module\.exports\s*=)\s+([A-Za-z_$][\w$]*)\s*(?:;|$)/m.exec(clean);
    if (defRef && !/^(?:function|async|class)$/.test(defRef[1])) {
      targetName = defRef[1];
    }
  } else if (targetName) {
    const aliasRe = new RegExp(`\\bexport\\s*\\{[^}]*\\b([A-Za-z_$][\\w$]*)\\s+as\\s+${escapeRegExp(targetName)}\\b[^}]*\\}`);
    const aliasM = aliasRe.exec(clean);
    if (aliasM) targetName = aliasM[1];
  }

  const patterns = [];
  if (targetName && targetName !== 'default') {
    const esc = escapeRegExp(targetName);
    patterns.push({ re: new RegExp(`\\bfunction\\s+${esc}\\s*\\(`), requireDeclSuffix: false });
    patterns.push({ re: new RegExp(`\\b(?:const|let|var)\\s+${esc}\\s*=\\s*(?:async\\s+)?function(?:\\s+${esc})?\\s*\\(`), requireDeclSuffix: false });
    patterns.push({ re: new RegExp(`\\b(?:const|let|var)\\s+${esc}\\s*=\\s*(?:async\\s+)?\\(`), requireDeclSuffix: true });
    patterns.push({ re: new RegExp(`(?:^|[,{;\\s])${esc}\\s*:\\s*(?:async\\s+)?(?:function\\s*)?\\(`), requireDeclSuffix: true });
    patterns.push({ re: new RegExp(`(?:^|[,{;\\s])(?:async\\s+)?${esc}\\s*\\(`), requireDeclSuffix: true });
    patterns.push({ re: new RegExp(`\\.${esc}\\s*=\\s*(?:async\\s+)?(?:function\\s*)?\\(`), requireDeclSuffix: true });
  }
  patterns.push({ re: /\bexport\s+default\s+(?:async\s+)?function(?:\s+[A-Za-z_$][\w$]*)?\s*\(/, requireDeclSuffix: false });
  patterns.push({ re: /\bexport\s+default\s+(?:async\s+)?\(/, requireDeclSuffix: true });
  patterns.push({ re: /\bmodule\.exports\s*=\s*(?:async\s+)?(?:function(?:\s+[A-Za-z_$][\w$]*)?)?\s*\(/, requireDeclSuffix: true });

  for (const { re, requireDeclSuffix } of patterns) {
    const gRe = new RegExp(re.source, 'g');
    let m;
    while ((m = gRe.exec(clean)) !== null) {
      const openIdx = m.index + m[0].length - 1;
      const closeIdx = findMatchingCloseParen(clean, openIdx);
      if (closeIdx < 0) continue;
      if (requireDeclSuffix) {
        const afterParen = clean.slice(closeIdx + 1, closeIdx + 60);
        if (!/^\s*(?::[^={;\n]{1,40})?\s*(?:\{|=>)/.test(afterParen)) continue;
      }
      const rawParams = splitTopLevelParams(clean.slice(openIdx + 1, closeIdx));
      return rawParams.map((raw, idx) => {
        const eqIdx = findTopLevelChar(raw, '=');
        const lhs = (eqIdx >= 0 ? raw.slice(0, eqIdx) : raw).replace(/^\.\.\./, '').trim();
        const rhs = eqIdx >= 0 ? raw.slice(eqIdx + 1).trim() : '';
        const defaultVal = parseSimpleLiteralDefault(rhs);
        const isDestructuredObj = lhs.startsWith('{') && lhs.endsWith('}');
        const name = isDestructuredObj ? '' : lhs.split(':')[0].trim();
        const destructuredProps = [];
        if (isDestructuredObj) {
          for (const propItem of splitTopLevelParams(lhs.slice(1, -1))) {
            const pEq = findTopLevelChar(propItem, '=');
            const pLhs = (pEq >= 0 ? propItem.slice(0, pEq) : propItem).trim();
            const pRhs = pEq >= 0 ? propItem.slice(pEq + 1).trim() : '';
            const pColon = findTopLevelChar(pLhs, ':');
            const keyName = (pColon >= 0 ? pLhs.slice(0, pColon) : pLhs).trim();
            if (/^[A-Za-z_$][\w$]*$/.test(keyName)) {
              destructuredProps.push({ key: keyName, defaultVal: parseSimpleLiteralDefault(pRhs) });
            }
          }
        }
        return {
          index: idx,
          name,
          defaultVal,
          isDestructuredObj,
          destructuredKeys: destructuredProps.map((x) => x.key),
          destructuredDefaults: Object.fromEntries(destructuredProps.map((x) => [x.key, x.defaultVal])),
        };
      });
    }
  }

  if (targetName && targetName !== 'default') {
    const esc = escapeRegExp(targetName);
    const singleArrow = new RegExp(`\\b(?:const|let|var)\\s+${esc}\\s*=\\s*(?:async\\s+)?([A-Za-z_$][\\w$]*)\\s*=>`).exec(clean);
    if (singleArrow) {
      return [{ index: 0, name: singleArrow[1], defaultVal: undefined, isDestructuredObj: false, destructuredKeys: [], destructuredDefaults: {} }];
    }
  }
  return [];
}

function readSlotValueFromCallArgs(argsBefore, slot, undefArgIndices = null) {
  if (!slot || !Array.isArray(argsBefore)) return undefined;
  if (slot.kind === 'object_prop') {
    const obj = argsBefore[slot.argIndex];
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return slot.defaultVal;
    if (!Object.hasOwn(obj, slot.prop) || obj[slot.prop] === undefined) return slot.defaultVal;
    return obj[slot.prop];
  }
  if (slot.index >= argsBefore.length) return slot.defaultVal;
  if (Array.isArray(undefArgIndices) && undefArgIndices.includes(slot.index)) return slot.defaultVal;
  return argsBefore[slot.index];
}

function isPlainRecordObject(v) {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v));
}

function inferFunctionParameterRoles(fnName, sourceCode, calls, analyzedAll = []) {
  const validCalls = (calls || []).filter((c) => !c.threw && Array.isArray(c.argsBefore));
  if (validCalls.length === 0) return null;
  const sigParams = extractFunctionParamSignature(sourceCode, fnName);
  const maxArity = Math.max(sigParams.length, ...validCalls.map((c) => c.argsBefore.length));
  if (maxArity <= 0) return null;

  const firstObjCall = validCalls.find((c) => c.argsBefore.length === 1 && isPlainRecordObject(c.argsBefore[0]));
  const isSingleObjectInput =
    maxArity === 1 &&
    Boolean(firstObjCall || sigParams[0]?.isDestructuredObj) &&
    validCalls.every((c) => c.argsBefore.length === 0 || c.argsBefore[0] == null || isPlainRecordObject(c.argsBefore[0]));

  const slots = [];
  if (isSingleObjectInput) {
    const dDefaults = sigParams[0]?.destructuredDefaults || {};
    const keySet = new Set(sigParams[0]?.destructuredKeys || []);
    for (const c of validCalls) {
      if (isPlainRecordObject(c.argsBefore[0])) {
        for (const k of Object.keys(c.argsBefore[0])) keySet.add(k);
      }
    }
    for (const key of keySet) {
      const dVal = Object.hasOwn(dDefaults, key) ? dDefaults[key] : undefined;
      const vals = validCalls
        .map((c) => {
          if (!isPlainRecordObject(c.argsBefore[0])) return dVal;
          return Object.hasOwn(c.argsBefore[0], key) ? c.argsBefore[0][key] : dVal;
        })
        .filter((v) => v !== undefined && v !== null);
      slots.push({ kind: 'object_prop', argIndex: 0, prop: key, name: key, defaultVal: dVal, vals });
    }
  } else {
    for (let i = 0; i < maxArity; i++) {
      const sp = sigParams[i] || { name: '', defaultVal: undefined };
      const vals = validCalls
        .map((c) => {
          if (i >= c.argsBefore.length) return sp.defaultVal;
          if (Array.isArray(c.undefArgIndices) && c.undefArgIndices.includes(i)) return sp.defaultVal;
          return c.argsBefore[i];
        })
        .filter((v) => v !== undefined && v !== null);
      slots.push({ kind: 'positional', index: i, name: sp.name || '', defaultVal: sp.defaultVal, vals });
    }
  }

  for (const sl of slots) {
    const boolCount = sl.vals.filter((v) => typeof v === 'boolean').length;
    const numCount = sl.vals.filter((v) => typeof v === 'number' && Number.isFinite(v)).length;
    const strVals = sl.vals.filter((v) => typeof v === 'string');
    sl.isBool = boolCount > 0 || typeof sl.defaultVal === 'boolean';
    sl.isNum = !sl.isBool && numCount > 0;
    sl.isEnumStr = !sl.isBool && !sl.isNum && (strVals.length > 0 || typeof sl.defaultVal === 'string');
    if (sl.isEnumStr) {
      const allStrs = [...new Set([...strVals, ...(typeof sl.defaultVal === 'string' ? [sl.defaultVal] : [])])];
      sl.privilegedSampleVal = allStrs.find((v) => classifyEnumFlagString(v) === 'privileged') || null;
      sl.normalSampleVal =
        allStrs.find((v) => classifyEnumFlagString(v) === 'normal') ||
        allStrs.find((v) => classifyEnumFlagString(v) !== 'privileged') ||
        null;
      sl.hasRecognizedEnumVals = Boolean(sl.privilegedSampleVal || allStrs.some((v) => classifyEnumFlagString(v) === 'normal'));
    } else if (sl.isBool) {
      sl.privilegedSampleVal = true;
      sl.normalSampleVal = false;
      sl.hasRecognizedEnumVals = false;
    }
  }

  let flagSlot =
    slots.find((s) => s.isBool && splitIdentTokens(s.name).some((t) => FLAG_KEYWORD_TOKENS.has(t))) ||
    slots.find((s) => s.isEnumStr && isFlagParamName(s.name) && s.hasRecognizedEnumVals) ||
    slots.find((s) => s.isBool && isFlagParamName(s.name)) ||
    slots.find((s) => s.isEnumStr && s.hasRecognizedEnumVals && !splitIdentTokens(s.name).some((t) => NON_FLAG_FIELD_TOKENS.has(t))) ||
    slots.find((s) => s.isEnumStr && isFlagParamName(s.name)) ||
    slots.find((s) => s.isBool && !splitIdentTokens(s.name).some((t) => CONFIG_BOOL_TOKENS.has(t))) ||
    slots.find((s) => s.isBool) ||
    slots.find((s) => !s.isNum && isFlagParamName(s.name)) ||
    null;

  const templateObj = isSingleObjectInput && firstObjCall ? { ...firstObjCall.argsBefore[0] } : null;
  const numericSlots = slots.filter((s) => s.isNum && s !== flagSlot);
  if (numericSlots.length === 0) {
    return { isSingleObjectInput, arity: maxArity, slots, flagSlot, baseSlot: null, metricSlot: null, sharedAmountAndMetric: false, ambiguous: false, templateObj };
  }
  if (numericSlots.length === 1) {
    return {
      isSingleObjectInput,
      arity: maxArity,
      slots,
      flagSlot,
      baseSlot: numericSlots[0],
      metricSlot: numericSlots[0],
      sharedAmountAndMetric: true,
      ambiguous: false,
      templateObj,
    };
  }

  const coreReqs = analyzedAll.filter((a) => !isSummaryLikeClause(a) && !a.isCleaningOrthogonal);
  const unitHints = new Set(coreReqs.map((a) => a.unitHint).filter(Boolean));
  const thresholds = [];
  for (const a of coreReqs) {
    if (a.metricRange?.min !== null && a.metricRange?.min !== undefined && a.metricRange.min > 0) thresholds.push(a.metricRange.min);
    if (a.metricRange?.max !== null && a.metricRange?.max !== undefined && a.metricRange.max > 0) thresholds.push(a.metricRange.max);
  }
  const hasAfterPhase = coreReqs.some((a) => a.eventPhase === 'after');
  const outcomeRatios = coreReqs
    .map((a) => (a.expectedOutcome?.kind === 'multiply_ratio' ? a.expectedOutcome.ratio : null))
    .filter((r) => typeof r === 'number');
  const outcomeDeltas = coreReqs
    .map((a) => (a.expectedOutcome?.kind === 'add_fixed' ? a.expectedOutcome.delta : a.expectedOutcome?.kind === 'sub_fixed' ? -a.expectedOutcome.delta : null))
    .filter((d) => typeof d === 'number');

  const scored = numericSlots.map((sl) => {
    let baseScore = 0;
    let metricScore = 0;
    const tokens = splitIdentTokens(sl.name);
    const lastTok = tokens[tokens.length - 1] || '';
    const hasBaseTok = tokens.some((t) => BASE_AMOUNT_TOKENS.has(t));
    const hasMetricTok = tokens.some((t) => METRIC_TOKENS.has(t));
    if (hasBaseTok) baseScore += BASE_AMOUNT_TOKENS.has(lastTok) ? 14 : 10;
    if (hasMetricTok) metricScore += METRIC_TOKENS.has(lastTok) ? 14 : 10;
    if (unitHints.has('age') && tokens.some((t) => /^(?:age|year|years|yr|yrs)$/.test(t))) metricScore += 8;
    if (unitHints.has('time') && tokens.some((t) => /^(?:hour|hours|hr|hrs|min|mins|minute|minutes|sec|second|day|days|time|before|after|start|deadline|checkin|checkout)$/.test(t))) metricScore += 8;
    if (unitHints.has('weight') && tokens.some((t) => /^(?:kg|weight|gram|grams|mass)$/.test(t))) metricScore += 8;
    if (unitHints.has('distance') && tokens.some((t) => /^(?:km|dist|distance|mile|miles)$/.test(t))) metricScore += 8;

    let retRelationHits = 0;
    let zeroRetWithOtherPos = 0;
    const observedFiniteVals = [];
    for (const c of validCalls) {
      const v = readSlotValueFromCallArgs(c.argsBefore, sl, c.undefArgIndices);
      const r = c.returnVal;
      if (typeof v !== 'number' || !Number.isFinite(v) || typeof r !== 'number' || !Number.isFinite(r)) continue;
      observedFiniteVals.push(v);
      if (v > 0) {
        if (Math.abs(r - v) <= 1e-6) retRelationHits += 2;
        else if (outcomeRatios.some((k) => Math.abs(r - v * k) <= 0.015)) retRelationHits += 2;
        else if (outcomeDeltas.some((d) => Math.abs(r - (v + d)) <= 1e-6)) retRelationHits += 2;
      }
      if (hasAfterPhase && v <= 0 && r === 0) {
        const otherPos = numericSlots.some((o) => o !== sl && Number(readSlotValueFromCallArgs(c.argsBefore, o, c.undefArgIndices)) > 0);
        if (otherPos) zeroRetWithOtherPos++;
      }
    }
    const spansSameThreshold = thresholds.some(
      (t) => observedFiniteVals.some((v) => v > 0 && v < t) && observedFiniteVals.some((v) => v >= t),
    );
    if (retRelationHits > 0) baseScore += Math.min(8, retRelationHits);
    if (zeroRetWithOtherPos > 0) metricScore += Math.min(6, zeroRetWithOtherPos * 2);
    if (spansSameThreshold) metricScore += 3;

    return { sl, baseScore, metricScore, baseNet: baseScore - metricScore, metricNet: metricScore - baseScore };
  });

  const byBase = [...scored].sort((a, b) => b.baseNet - a.baseNet || b.baseScore - a.baseScore);
  const bestBase = byBase[0];
  const remaining = scored.filter((x) => x.sl !== bestBase.sl).sort((a, b) => b.metricNet - a.metricNet || b.metricScore - a.metricScore);
  const bestMetric = remaining[0];

  const baseConfident = bestBase && bestBase.baseScore > 0 && bestBase.baseNet > 0;
  const metricConfident = bestMetric && bestMetric.metricScore > 0 && bestMetric.metricNet >= 0;
  const ambiguous = !(baseConfident && metricConfident && bestBase.sl !== bestMetric.sl);

  return {
    isSingleObjectInput,
    arity: maxArity,
    slots,
    flagSlot,
    baseSlot: ambiguous ? null : bestBase.sl,
    metricSlot: ambiguous ? null : bestMetric.sl,
    sharedAmountAndMetric: false,
    ambiguous,
    templateObj,
  };
}

function metricValueMatchesRange(val, range) {
  if (typeof val !== 'number' || !Number.isFinite(val)) return false;
  if (!range) return true;
  if (range.min !== null && range.min !== undefined) {
    if (range.minInclusive ? val < range.min - 1e-9 : val <= range.min + 1e-9) return false;
  }
  if (range.max !== null && range.max !== undefined) {
    if (range.maxInclusive ? val > range.max + 1e-9 : val >= range.max - 1e-9) return false;
  }
  return true;
}

function intersectMetricRanges(r1, r2) {
  const a = r1 || { min: null, minInclusive: false, max: null, maxInclusive: false };
  const b = r2 || { min: null, minInclusive: false, max: null, maxInclusive: false };
  let min = a.min;
  let minInclusive = Boolean(a.minInclusive);
  if (b.min !== null && b.min !== undefined) {
    if (min === null || min === undefined || b.min > min + 1e-9) {
      min = b.min;
      minInclusive = Boolean(b.minInclusive);
    } else if (Math.abs(b.min - min) <= 1e-9) {
      minInclusive = minInclusive && Boolean(b.minInclusive);
    }
  }
  let max = a.max;
  let maxInclusive = Boolean(a.maxInclusive);
  if (b.max !== null && b.max !== undefined) {
    if (max === null || max === undefined || b.max < max - 1e-9) {
      max = b.max;
      maxInclusive = Boolean(b.maxInclusive);
    } else if (Math.abs(b.max - max) <= 1e-9) {
      maxInclusive = maxInclusive && Boolean(b.maxInclusive);
    }
  }
  if (min !== null && min !== undefined && max !== null && max !== undefined) {
    if (min > max + 1e-9) return null;
    if (Math.abs(min - max) <= 1e-9 && !(minInclusive && maxInclusive)) return null;
  }
  return { min, minInclusive, max, maxInclusive };
}

function evalRuleExpectedOutcome(outcome, baseVal, outputMode = 'total_amount') {
  if (!outcome || typeof baseVal !== 'number' || !Number.isFinite(baseVal)) return null;
  if (outcome.kind === 'zero') return 0;
  if (outcome.kind === 'identity') {
    if (outputMode === 'fee_only' && outcome.isWaiveFee) return 0;
    return baseVal;
  }
  if (outcome.kind === 'multiply_ratio') {
    if (outputMode === 'fee_only' && typeof outcome.feeRatio === 'number') {
      return Number((baseVal * outcome.feeRatio).toFixed(8));
    }
    return Number((baseVal * outcome.ratio).toFixed(8));
  }
  if (outcome.kind === 'add_fixed') {
    return outputMode === 'fee_only' ? outcome.delta : Number((baseVal + outcome.delta).toFixed(8));
  }
  if (outcome.kind === 'sub_fixed') return Number(Math.max(0, baseVal - outcome.delta).toFixed(8));
  return null;
}

function observedMatchesExpectedNumeric(observed, expected) {
  if (typeof observed !== 'number' || !Number.isFinite(observed) || typeof expected !== 'number' || !Number.isFinite(expected)) {
    return false;
  }
  const roundedHalfUp = Math.round((expected + Math.sign(expected) * Number.EPSILON) * 100) / 100;
  return (
    Math.abs(observed - expected) <= 1e-6 ||
    Math.abs(observed - Number(expected.toFixed(2))) <= 1e-6 ||
    Math.abs(observed - roundedHalfUp) <= 1e-6
  );
}

function outcomesDifferOnBases(outA, outB, baseCandidates, outputMode) {
  const list = Array.isArray(baseCandidates) && baseCandidates.length > 0 ? baseCandidates : [100, 150, 200, 333];
  return list.some((bv) => {
    const va = evalRuleExpectedOutcome(outA, bv, outputMode);
    const vb = evalRuleExpectedOutcome(outB, bv, outputMode);
    return va !== null && vb !== null && !observedMatchesExpectedNumeric(va, vb);
  });
}

function buildProbeArgsForSchema(paramSchema, baseVal, metricVal, isPriv) {
  if (!paramSchema) return null;
  let flagVal = undefined;
  if (paramSchema.flagSlot && isPriv !== undefined) {
    if (paramSchema.flagSlot.isBool) {
      flagVal = Boolean(isPriv);
    } else if (paramSchema.flagSlot.isEnumStr) {
      flagVal = isPriv ? paramSchema.flagSlot.privilegedSampleVal : paramSchema.flagSlot.normalSampleVal;
      if (flagVal === null || flagVal === undefined) return null;
    }
  }
  if (paramSchema.isSingleObjectInput) {
    const obj = { ...(paramSchema.templateObj || {}) };
    if (paramSchema.baseSlot) obj[paramSchema.baseSlot.prop] = baseVal;
    if (paramSchema.metricSlot) obj[paramSchema.metricSlot.prop] = metricVal;
    if (paramSchema.flagSlot && flagVal !== undefined) obj[paramSchema.flagSlot.prop] = flagVal;
    return [obj];
  }
  const args = new Array(paramSchema.arity).fill(undefined);
  for (const sl of paramSchema.slots) {
    if (sl.defaultVal !== undefined) args[sl.index] = sl.defaultVal;
    else if (sl.vals.length > 0) args[sl.index] = sl.vals[0];
  }
  if (paramSchema.baseSlot) args[paramSchema.baseSlot.index] = baseVal;
  if (paramSchema.metricSlot) args[paramSchema.metricSlot.index] = metricVal;
  if (paramSchema.flagSlot && flagVal !== undefined) args[paramSchema.flagSlot.index] = flagVal;
  return args;
}

function pickSampleMetricsInRange(range, avoidSet = new Set()) {
  if (!range) return [20, 50];
  const min = range.min;
  const max = range.max;
  if (max !== null && max !== undefined && max <= 0) {
    return range.maxInclusive ? [0, -3] : [-1, -3];
  }
  if (min !== null && min !== undefined && max !== null && max !== undefined) {
    const lo = range.minInclusive ? min : min + (max - min >= 4 ? 1 : (max - min) * 0.25);
    const hi = range.maxInclusive ? max : max - (max - min >= 4 ? 1 : (max - min) * 0.25);
    const mid = Number(((min + max) / 2).toFixed(4));
    const nearHi = Number((max - (max - min >= 2 ? 1 : (max - min) * 0.2)).toFixed(4));
    const nearLo = Number((min + Math.max(1, Math.floor((max - min) * 0.2))).toFixed(4));
    const pts = [];
    for (const cand of [mid, nearHi, nearLo, lo, hi]) {
      if (metricValueMatchesRange(cand, range) && !pts.includes(cand)) pts.push(cand);
      if (pts.length >= 3) break;
    }
    return pts;
  }
  if (max !== null && max !== undefined) {
    const p1 = max >= 10 ? Math.max(1, Math.round(max * 0.2)) : Math.max(1, Math.floor(max - 2));
    const p2 = max >= 2 ? max - 1 : Number((max * 0.5).toFixed(4));
    const pts = [p1, p2].filter((v) => v > 0 && metricValueMatchesRange(v, range) && !avoidSet.has(v));
    return [...new Set(pts.length > 0 ? pts : [Number((max * 0.5).toFixed(4))])];
  }
  if (min !== null && min !== undefined) {
    const p1 = min > 0 ? Math.max(min + 6, Math.round(min * 1.5)) : 12;
    const p2 = min > 0 ? Math.max(min + 12, Math.round(min * 2)) : 30;
    return [...new Set([p1, p2].filter((v) => metricValueMatchesRange(v, range)))];
  }
  return [20, 50];
}

function computeComplementRanges(boundedRanges, domainMin = 0, domainMinInclusive = false) {
  const valid = (boundedRanges || [])
    .filter((r) => r && (r.min !== null || r.max !== null))
    .map((r) => ({
      min: r.min !== null && r.min !== undefined ? r.min : -Infinity,
      minInclusive: r.min !== null && r.min !== undefined ? Boolean(r.minInclusive) : false,
      max: r.max !== null && r.max !== undefined ? r.max : Infinity,
      maxInclusive: r.max !== null && r.max !== undefined ? Boolean(r.maxInclusive) : false,
    }))
    .filter((r) => r.max > domainMin || (Math.abs(r.max - domainMin) <= 1e-9 && r.maxInclusive && domainMinInclusive))
    .sort((a, b) => a.min - b.min || (a.minInclusive === b.minInclusive ? 0 : a.minInclusive ? -1 : 1));

  const out = [];
  let curMin = domainMin;
  let curMinInc = domainMinInclusive;
  for (const r of valid) {
    if (r.min > curMin + 1e-9 || (Math.abs(r.min - curMin) <= 1e-9 && curMinInc && !r.minInclusive)) {
      out.push({
        min: curMin,
        minInclusive: curMinInc,
        max: r.min,
        maxInclusive: !r.minInclusive,
      });
    }
    if (r.max === Infinity) {
      curMin = Infinity;
      break;
    }
    if (r.max > curMin + 1e-9 || (Math.abs(r.max - curMin) <= 1e-9 && r.maxInclusive)) {
      curMin = r.max;
      curMinInc = !r.maxInclusive;
    }
  }
  if (curMin !== Infinity) {
    out.push({ min: curMin, minInclusive: curMinInc, max: null, maxInclusive: false });
  }
  return out;
}

function getRuleRanges(rule) {
  if (Array.isArray(rule?.metricRanges) && rule.metricRanges.length > 0) return rule.metricRanges;
  return rule?.metricRange ? [rule.metricRange] : [null];
}

function metricValueMatchesRule(val, rule) {
  return getRuleRanges(rule).some((rg) => metricValueMatchesRange(val, rg));
}

function buildMultiParamRuleModel(analyzedAll, paramSchema, assertedCalls, contract = null) {
  if (!paramSchema) return null;
  if (Array.isArray(contract?.declaredEntrypoints) && contract.declaredEntrypoints.length > 0) return null;
  const coreReqs = (analyzedAll || []).filter((a) => !isSummaryLikeClause(a) && !a.isCleaningOrthogonal);
  if (coreReqs.length < 2) return null;
  if (
    coreReqs.some((a) =>
      (a.ruleDimensions || []).some((d) =>
        ['base_tier', 'excess_tier', 'rounding_step', 'cap_max', 'discount_cap', 'floor_min', 'threshold_discount'].includes(d.type),
      ),
    )
  ) {
    return null;
  }

  const structuredOutcomeCount = coreReqs.filter((a) => Boolean(a.expectedOutcome)).length;
  const hasRangeOrSubject = coreReqs.some((a) => Boolean(a.metricRange) || a.subjectRole !== 'any');
  if (structuredOutcomeCount < 2 || !hasRangeOrSubject) return null;

  const distinctPrivTags = new Set(coreReqs.filter((a) => a.subjectRole === 'privileged' && a.privilegedTag).map((a) => a.privilegedTag));
  if (distinctPrivTags.size >= 2) return null;

  const fullText = `${contract?.plainRequest || ''} ${analyzedAll.map((a) => a.clause).join(' ')}`;
  const explicitFeeOnlyTitle =
    /(?:修复|计算|编写|实现)[^，,。；;]{0,12}(?:手续费|违约金|服务费|配送费|运费|停车费|占位费)(?:计算)?(?:函数|模块|逻辑)/.test(fullText) &&
    !/(?:应付总额|含.{0,10}费.{0,6}总额|最终应付|实付|总价|总额|全额退款|全额退|全价|半价|原价)/.test(fullText);
  let outputMode = 'fee_only';
  if (
    !explicitFeeOnlyTitle &&
    /(?:应付总额|含.{0,10}费.{0,6}总额|最终应付|实付|总价|总额|全额退款|全额退|退款(?!手续费|违约金|服务费|费)|全价|半价|原价|打\d+折|满\d+减\d+)/.test(fullText)
  ) {
    outputMode = 'total_amount';
  } else if (!explicitFeeOnlyTitle && paramSchema.baseSlot) {
    const identityLike = (assertedCalls || []).some((c) => {
      const bv = readSlotValueFromCallArgs(c.argsBefore, paramSchema.baseSlot, c.undefArgIndices);
      return typeof bv === 'number' && bv > 0 && typeof c.returnVal === 'number' && (Math.abs(c.returnVal - bv) <= 1e-6 || c.returnVal > bv);
    });
    if (identityLike) outputMode = 'total_amount';
  }

  const closedLowerBounds = new Set();
  for (const a of coreReqs) {
    if (a.metricRange && a.metricRange.min !== null && a.metricRange.min !== undefined && a.metricRange.minInclusive) {
      closedLowerBounds.add(a.metricRange.min);
    }
  }
  const hasPrivilegedRule = coreReqs.some((a) => a.subjectRole === 'privileged');

  const rules = coreReqs.map((a) => {
    const range = a.metricRange ? { ...a.metricRange } : null;
    if (range && range.softInclusiveUpper && range.max !== null && closedLowerBounds.has(range.max)) {
      range.maxInclusive = false;
    }
    if (range && range.min === null && range.max !== null && range.max > 0 && a.eventPhase !== 'after') {
      range.min = 0;
      range.minInclusive = a.unitHint === 'age';
    }
    if (!range && a.unconditionalMetric) {
      return {
        reqId: a.reqId,
        clause: a.clause,
        subjectRole: a.subjectRole,
        effectiveSubjectRole: a.subjectRole,
        eventPhase: a.eventPhase,
        unconditionalMetric: true,
        isFallbackClause: false,
        metricRange: { min: 0, minInclusive: false, max: null, maxInclusive: false },
        metricRanges: null,
        expectedOutcome: a.expectedOutcome,
        priority: a.subjectRole === 'privileged' ? 2 : 1,
        diffRanges: [],
        requiredExactBounds: [],
      };
    }
    const isUnboundedFallback = !range && a.subjectRole === 'any' && (a.isFallbackClause || coreReqs.some((o) => o !== a && Boolean(o.metricRange)));
    return {
      reqId: a.reqId,
      clause: a.clause,
      subjectRole: a.subjectRole,
      effectiveSubjectRole: a.subjectRole,
      eventPhase: a.eventPhase,
      unconditionalMetric: Boolean(a.unconditionalMetric),
      isFallbackClause: isUnboundedFallback,
      metricRange: range,
      metricRanges: null,
      expectedOutcome: a.expectedOutcome,
      priority: a.eventPhase === 'after' ? 3 : a.subjectRole === 'privileged' ? 2 : isUnboundedFallback ? 0 : 1,
      diffRanges: [],
      requiredExactBounds: [],
    };
  });

  const isAgeDomain = coreReqs.some((a) => a.unitHint === 'age');
  for (const r of rules) {
    if (!r.isFallbackClause) continue;
    const peerBoundedRanges = rules
      .filter((o) => o !== r && !o.isFallbackClause && o.effectiveSubjectRole !== 'privileged' && o.eventPhase !== 'after' && Boolean(o.metricRange))
      .map((o) => o.metricRange);
    if (peerBoundedRanges.length > 0) {
      const comp = computeComplementRanges(peerBoundedRanges, 0, isAgeDomain);
      if (comp.length === 1) {
        r.metricRange = comp[0];
        r.metricRanges = comp;
      } else if (comp.length > 1) {
        r.metricRange = comp[0];
        r.metricRanges = comp;
      }
    }
  }

  if (hasPrivilegedRule) {
    const privRules = rules.filter((r) => r.subjectRole === 'privileged');
    for (const r of rules) {
      if (r.subjectRole !== 'any' || r.eventPhase === 'after') continue;
      const overlappedWithDiffPriv = privRules.some((pr) => {
        for (const rRg of getRuleRanges(r)) {
          for (const pRg of getRuleRanges(pr)) {
            const inter = intersectMetricRanges(rRg, pRg);
            if (!inter) continue;
            const testBases = paramSchema.sharedAmountAndMetric ? pickSampleMetricsInRange(inter) : [100, 150, 200, 333];
            if (outcomesDifferOnBases(r.expectedOutcome, pr.expectedOutcome, testBases, outputMode)) return true;
          }
        }
        return false;
      });
      if (overlappedWithDiffPriv) r.effectiveSubjectRole = 'normal';
    }
  }

  for (const pr of rules.filter((r) => r.effectiveSubjectRole === 'privileged')) {
    for (const nr of rules.filter((r) => r.effectiveSubjectRole === 'normal' || (r.effectiveSubjectRole === 'any' && r.eventPhase !== 'after'))) {
      for (const pRg of getRuleRanges(pr)) {
        for (const nRg of getRuleRanges(nr)) {
          const inter = intersectMetricRanges(pRg, nRg);
          if (!inter) continue;
          const sampleBases = paramSchema.sharedAmountAndMetric ? pickSampleMetricsInRange(inter) : [100, 150, 200, 333];
          if (outcomesDifferOnBases(pr.expectedOutcome, nr.expectedOutcome, sampleBases, outputMode)) {
            pr.diffRanges.push(inter);
          }
        }
      }
    }
  }

  for (const r of rules) {
    if (!r.expectedOutcome) continue;
    for (const rRg of getRuleRanges(r)) {
      if (!rRg) continue;
      if (rRg.min !== null && rRg.min >= 0 && rRg.minInclusive) {
        const b = rRg.min;
        const sampleBases = paramSchema.sharedAmountAndMetric ? [b > 0 ? b : 50] : [100, 150, 200, 333];
        const hasLeftAdjacentDiff = rules.some((o) => {
          if (o === r || !o.expectedOutcome) return false;
          if (r.effectiveSubjectRole !== 'any' && o.effectiveSubjectRole !== 'any' && r.effectiveSubjectRole !== o.effectiveSubjectRole) return false;
          return getRuleRanges(o).some((oRg) => {
            if (!oRg) return false;
            const touchesLeft = oRg.max !== null && Math.abs(oRg.max - b) <= 1e-9 && !oRg.maxInclusive;
            return touchesLeft && outcomesDifferOnBases(r.expectedOutcome, o.expectedOutcome, sampleBases, outputMode);
          });
        });
        if (hasLeftAdjacentDiff && !r.requiredExactBounds.includes(b)) r.requiredExactBounds.push(b);
      }
      if (rRg.max !== null && rRg.max >= 0 && rRg.maxInclusive) {
        const b = rRg.max;
        const sampleBases = paramSchema.sharedAmountAndMetric ? [b > 0 ? b : 50] : [100, 150, 200, 333];
        const hasRightAdjacentDiff = rules.some((o) => {
          if (o === r || !o.expectedOutcome) return false;
          if (r.effectiveSubjectRole !== 'any' && o.effectiveSubjectRole !== 'any' && r.effectiveSubjectRole !== o.effectiveSubjectRole) return false;
          return getRuleRanges(o).some((oRg) => {
            if (!oRg) return false;
            const touchesRight = oRg.min !== null && Math.abs(oRg.min - b) <= 1e-9 && !oRg.minInclusive;
            return touchesRight && outcomesDifferOnBases(r.expectedOutcome, o.expectedOutcome, sampleBases, outputMode);
          });
        });
        if (hasRightAdjacentDiff && !r.requiredExactBounds.includes(b)) r.requiredExactBounds.push(b);
      }
    }
  }

  const allRulesComplete = rules.every((r) => Boolean(r.expectedOutcome) && (Boolean(r.metricRange) || r.effectiveSubjectRole !== 'any' || r.isFallbackClause));
  const flagReady =
    !hasPrivilegedRule ||
    Boolean(
      paramSchema.flagSlot &&
        (paramSchema.flagSlot.isBool ||
          (paramSchema.flagSlot.isEnumStr && paramSchema.flagSlot.privilegedSampleVal !== null && paramSchema.flagSlot.normalSampleVal !== null)),
    );
  const canEvalBase = !paramSchema.ambiguous && Boolean(paramSchema.baseSlot) && Boolean(paramSchema.metricSlot);

  const evalMultiParam = (baseVal, metricVal, isPriv) => {
    for (const prio of [3, 2, 1, 0]) {
      const hits = rules.filter((r) => {
        if (r.priority !== prio) return false;
        if (r.effectiveSubjectRole === 'privileged' && !isPriv) return false;
        if (r.effectiveSubjectRole === 'normal' && isPriv) return false;
        return metricValueMatchesRule(metricVal, r);
      });
      if (hits.length === 0) continue;
      const vals = hits.map((h) => evalRuleExpectedOutcome(h.expectedOutcome, baseVal, outputMode));
      if (vals.some((v) => v === null)) return { conflict: true };
      const first = vals[0];
      if (vals.some((v) => !observedMatchesExpectedNumeric(v, first))) return { conflict: true };
      return { value: first, matchedReqIds: hits.map((h) => h.reqId), priority: prio };
    }
    return null;
  };

  let canSynthesizeOracle = allRulesComplete && flagReady && canEvalBase;
  const probes = [];
  if (canSynthesizeOracle) {
    const thresholdSet = new Set();
    for (const r of rules) {
      for (const rg of getRuleRanges(r)) {
        if (rg?.min > 0) thresholdSet.add(rg.min);
        if (rg?.max > 0) thresholdSet.add(rg.max);
      }
    }
    const basePool = [200, 120, 80, 160, 250, 320].filter((v) => !thresholdSet.has(v));
    const baseA = basePool[0] || 200;
    const baseB = basePool[1] || 120;
    const seenArgsKey = new Set();

    const addProbe = (probeId, baseVal, metricVal, isPriv, reqIds, ruleDesc) => {
      const ev = evalMultiParam(baseVal, metricVal, Boolean(isPriv));
      if (!ev || ev.conflict) {
        if (ev?.conflict) canSynthesizeOracle = false;
        return;
      }
      const args = buildProbeArgsForSchema(paramSchema, baseVal, metricVal, paramSchema.flagSlot ? Boolean(isPriv) : undefined);
      if (!args) return;
      const key = JSON.stringify(args);
      if (seenArgsKey.has(key)) return;
      seenArgsKey.add(key);
      probes.push({
        probeId,
        args,
        expected: ev.value,
        expectThrow: false,
        coversReqIds: [...new Set([...reqIds, ...ev.matchedReqIds].filter(Boolean))],
        ruleDesc,
      });
    };

    const hasFlagPair = Boolean(
      paramSchema.flagSlot &&
        (paramSchema.flagSlot.isBool ||
          (paramSchema.flagSlot.isEnumStr && paramSchema.flagSlot.privilegedSampleVal !== null && paramSchema.flagSlot.normalSampleVal !== null)),
    );

    for (const r of rules) {
      if (r.eventPhase === 'after') {
        const afterPts = [0, -3];
        for (const mVal of afterPts) {
          addProbe(`mp-${r.reqId}-after-${mVal}-normal`, baseA, mVal, false, [r.reqId], `${r.clause}（普通正金额）`);
          if (hasFlagPair) {
            addProbe(`mp-${r.reqId}-after-${mVal}-priv`, baseA, mVal, true, [r.reqId], `${r.clause}（特权正金额）`);
          }
        }
        continue;
      }
      if (r.effectiveSubjectRole === 'privileged') {
        const targetRanges = r.diffRanges.length > 0 ? r.diffRanges : getRuleRanges(r);
        for (let di = 0; di < targetRanges.length; di++) {
          const pts = pickSampleMetricsInRange(targetRanges[di], thresholdSet);
          pts.slice(0, 3).forEach((mVal, pi) => {
            const bVal = paramSchema.sharedAmountAndMetric ? mVal : pi % 2 === 0 ? baseA : baseB;
            addProbe(`mp-${r.reqId}-priv-diff-${di}-${pi}`, bVal, mVal, true, [r.reqId], `${r.clause}（区分域特权）`);
            addProbe(`mp-${r.reqId}-norm-pair-${di}-${pi}`, bVal, mVal, false, [], `区分域普通对照`);
          });
        }
        continue;
      }

      const isPriv = false;
      for (const bValBound of r.requiredExactBounds) {
        const bAmt = paramSchema.sharedAmountAndMetric ? (bValBound > 0 ? bValBound : baseA) : baseA;
        addProbe(`mp-${r.reqId}-exact-${bValBound}`, bAmt, bValBound, isPriv, [r.reqId], `${r.clause}（临界等号边界 ${bValBound}）`);
      }
      const ruleRangeList = getRuleRanges(r);
      ruleRangeList.forEach((rg, rIdx) => {
        const interiorPts = pickSampleMetricsInRange(rg, thresholdSet);
        interiorPts.slice(0, 3).forEach((mVal, pi) => {
          const bAmt = paramSchema.sharedAmountAndMetric ? mVal : pi % 2 === 0 ? baseA : baseB;
          addProbe(`mp-${r.reqId}-in-${rIdx}-${pi}`, bAmt, mVal, isPriv, [r.reqId], `${r.clause}（区间精算${pi + 1}）`);
        });
        if (!paramSchema.sharedAmountAndMetric && interiorPts.length === 1) {
          addProbe(`mp-${r.reqId}-alt-amt-${rIdx}`, baseB, interiorPts[0], isPriv, [r.reqId], `${r.clause}（不同金额复核）`);
        }
      });
    }
    if (probes.length === 0) canSynthesizeOracle = false;
  }

  return {
    outputMode,
    hasPrivilegedRule,
    paramSchema,
    rules,
    rulesByReqId: new Map(rules.map((r) => [r.reqId, r])),
    evalMultiParam,
    canSynthesizeOracle,
    probes,
  };
}

function callMatchesRuleDimension(call, dim, allAssertedCalls, allAnalyzed, paramSchema = null) {
  const nums = extractAllFiniteNumbersFromValue(call.argsBefore, [], 0, IGNORED_META_NUM_KEY_RE);
  const retNums = extractAllFiniteNumbersFromValue(call.returnVal, [], 0, IGNORED_LIMIT_CONFIG_KEY_RE);
  const argsBlob = JSON.stringify(call.argsBefore || []).toLowerCase();
  const baseLimitHint = allAnalyzed.flatMap((a) => a.ruleDimensions).find((d) => d.type === 'base_tier')?.baseLimit ?? null;
  const hasCap = allAnalyzed.flatMap((a) => a.ruleDimensions).some((d) => d.type === 'cap_max');
  const scale = detectUnitScaleFactor(allAssertedCalls, allAnalyzed);
  const inS = scale ? scale.inScale : 1;
  const outS = scale ? scale.outScale : 1;
  const metricVal = paramSchema && !paramSchema.ambiguous && paramSchema.metricSlot
    ? readSlotValueFromCallArgs(call.argsBefore, paramSchema.metricSlot, call.undefArgIndices)
    : undefined;
  const baseVal = paramSchema && !paramSchema.ambiguous && paramSchema.baseSlot
    ? readSlotValueFromCallArgs(call.argsBefore, paramSchema.baseSlot, call.undefArgIndices)
    : undefined;
  const metricNums = typeof metricVal === 'number' && Number.isFinite(metricVal) ? [metricVal] : nums;
  const baseNums = typeof baseVal === 'number' && Number.isFinite(baseVal) ? [baseVal] : nums;

  if (dim.type === 'base_tier') {
    if (call.threw) return false;
    const effLimit = dim.baseLimit * inS;
    const hitNum = metricNums.some((v) => v > 0 && v <= effLimit + 1e-9);
    if (!hitNum) return false;
    if (typeof call.returnVal === 'number' && dim.baseMode === 'flat_bundle' && !hasCap && typeof dim.baseValue === 'number') {
      return Math.abs(call.returnVal - dim.baseValue * outS) <= 1e-6 && call.numericPerturbKilled !== false;
    }
    return call.numericPerturbKilled !== false;
  }

  if (dim.type === 'excess_tier') {
    if (call.threw) return false;
    const thr = (dim.threshold !== null ? dim.threshold : (baseLimitHint ?? 1)) * inS;
    const hitNum = metricNums.some((v) => v > thr + 1e-9);
    if (!hitNum) return false;
    if (call.numericPerturbKilled === false) return false;
    if (typeof call.returnVal === 'number' && !hasCap) {
      const baseCall = allAssertedCalls.find((oc) => {
        if (oc.threw || typeof oc.returnVal !== 'number') return false;
        const ocMetric = paramSchema && !paramSchema.ambiguous && paramSchema.metricSlot
          ? readSlotValueFromCallArgs(oc.argsBefore, paramSchema.metricSlot, oc.undefArgIndices)
          : undefined;
        const ocNums = typeof ocMetric === 'number' && Number.isFinite(ocMetric)
          ? [ocMetric]
          : extractAllFiniteNumbersFromValue(oc.argsBefore, [], 0, IGNORED_META_NUM_KEY_RE);
        return ocNums.some((v) => v > 0 && v <= thr + 1e-9);
      });
      if (baseCall && Math.abs(call.returnVal - baseCall.returnVal) <= 1e-9 && dim.stepRate > 0) {
        return false;
      }
    }
    return true;
  }

  if (dim.type === 'rounding_step') {
    if (call.threw) return false;
    const step = (dim.step || 1) * inS;
    const hasNonMultiple = metricNums.some((v) => v > 0 && Math.abs(v / step - Math.round(v / step)) > 1e-6);
    if (!hasNonMultiple) return false;
    return call.numericPerturbKilled !== false;
  }

  if (dim.type === 'cap_max') {
    if (call.threw || call.numericPerturbKilled === false) return false;
    return retNums.some((r) => Math.abs(r - dim.limit * outS) <= 1e-6);
  }

  if (dim.type === 'discount_cap') {
    if (call.threw || call.numericPerturbKilled === false) return false;
    const posIn = baseNums.find((v) => v > 0);
    if (posIn !== undefined && typeof call.returnVal === 'number') {
      return Math.abs(posIn - call.returnVal - dim.limit * outS) <= 1e-6;
    }
    return retNums.length > 0;
  }

  if (dim.type === 'floor_min') {
    if (call.threw || call.numericPerturbKilled === false) return false;
    return retNums.some((r) => Math.abs(r - dim.limit * outS) <= 1e-6);
  }

  if (dim.type === 'threshold_discount') {
    if (call.threw || call.numericPerturbKilled === false) return false;
    const hitNum = baseNums.find((v) => v >= dim.threshold * inS - 1e-9);
    if (hitNum === undefined) return false;
    if (typeof call.returnVal === 'number') {
      return call.returnVal < hitNum - 1e-9;
    }
    return true;
  }

  if (dim.type === 'percent_rate') {
    if (call.threw || call.numericPerturbKilled === false) return false;
    if (!baseNums.some((v) => v > 0)) return false;
    if (dim.isDeduction && typeof call.returnVal === 'number') {
      const positiveInputs = baseNums.filter((v) => v > 0);
      if (positiveInputs.length > 0 && !positiveInputs.some((v) => call.returnVal < v - 1e-9)) {
        return false;
      }
    }
    return true;
  }

  if (dim.type === 'range_below') {
    if (call.threw || call.numericPerturbKilled === false) return false;
    return metricNums.some((v) => v > 0 && (dim.inclusive ? v <= dim.upperBound * inS + 1e-9 : v < dim.upperBound * inS - 1e-9));
  }

  if (dim.type === 'range_above') {
    if (call.threw || call.numericPerturbKilled === false) return false;
    return metricNums.some((v) => (dim.inclusive ? v >= dim.lowerBound * inS - 1e-9 : v > dim.lowerBound * inS + 1e-9));
  }

  if (dim.type === 'zero_or_negative_guard') {
    const checkNums = metricNums;
    const hasZero = checkNums.some((v) => v === 0);
    const hasNeg = checkNums.some((v) => v < 0);
    const hasNullish = Array.isArray(call.argsBefore) && call.argsBefore.some((a) => a === null || a === undefined || a === '' || (typeof a === 'string' && !a.trim()));
    if (paramSchema && !paramSchema.sharedAmountAndMetric && !paramSchema.ambiguous && paramSchema.baseSlot && paramSchema.metricSlot) {
      if (!(typeof baseVal === 'number' && Number.isFinite(baseVal) && baseVal > 0)) return false;
    }
    const hasBoundaryArg =
      (dim.appliesToZero && hasZero) ||
      (dim.appliesToNegative && hasNeg) ||
      (!dim.appliesToZero && !dim.appliesToNegative && (hasZero || hasNeg)) ||
      (hasNullish && !(paramSchema && !paramSchema.sharedAmountAndMetric && paramSchema.metricSlot));
    if (!hasBoundaryArg) return false;
    if (dim.expectThrow) return Boolean(call.threw);
    if (dim.expectZero) return !call.threw && (call.returnVal === 0 || retNums.includes(0));
    return (
      Boolean(call.threw) ||
      call.returnVal === 0 ||
      call.returnVal === false ||
      call.returnVal === null ||
      (call.returnVal && typeof call.returnVal === 'object' && (call.returnVal.ok === false || call.returnVal.valid === false || call.returnVal.allowed === false || Boolean(call.returnVal.error)))
    );
  }

  if (dim.type === 'boolean_or_enum_branch') {
    if (call.numericPerturbKilled === false) return false;
    const tokens = dim.tokens || [];
    const specialPositive = tokens.some((t) => /^(?:vip|会员|加急|周末|节假日|夜间|偏远|新用户|老用户|免收|免费)$/.test(t));
    const specialNormal = tokens.some((t) => /^(?:普通用户|工作日|原价|全额)$/.test(t));
    const isWaiveOrFreeIntent = tokens.some((t) => /^(?:免收|免费|包邮)$/.test(t));
    const hasNumericNonPrivPeerCollision = () => {
      const fSlot = paramSchema?.flagSlot;
      const curNonFlagNums = extractAllFiniteNumbersFromValue(call.argsBefore, [], 0, IGNORED_META_NUM_KEY_RE);
      if (curNonFlagNums.length === 0) return false;
      const peer = allAssertedCalls.find((oc) => {
        if (oc === call || oc.threw) return false;
        const ocIsPriv = fSlot
          ? (fSlot.isBool
              ? Boolean(readSlotValueFromCallArgs(oc.argsBefore, fSlot, oc.undefArgIndices))
              : classifyEnumFlagString(readSlotValueFromCallArgs(oc.argsBefore, fSlot, oc.undefArgIndices)) === 'privileged')
          : extractAllBooleansFromValue(oc.argsBefore).includes(true);
        if (ocIsPriv) return false;
        const ocNums = extractAllFiniteNumbersFromValue(oc.argsBefore, [], 0, IGNORED_META_NUM_KEY_RE);
        return JSON.stringify(ocNums) === JSON.stringify(curNonFlagNums);
      });
      if (peer && canonicalKeyOfItem(peer.returnVal) === canonicalKeyOfItem(call.returnVal)) {
        return true;
      }
      if (isWaiveOrFreeIntent && typeof call.returnVal === 'number' && Number.isFinite(call.returnVal) && call.returnVal > 0) {
        if (!peer || typeof peer.returnVal !== 'number' || !(call.returnVal < peer.returnVal - 1e-9)) {
          return true;
        }
      }
      return false;
    };
    if (tokens.some((t) => /^[a-z0-9_-]{2,}$/.test(t) && argsBlob.includes(t))) {
      if (specialPositive && hasNumericNonPrivPeerCollision()) return false;
      return true;
    }
    const bools = extractAllBooleansFromValue(call.argsBefore);
    const anyCallHasBool = allAssertedCalls.some((oc) => extractAllBooleansFromValue(oc.argsBefore).length > 0);
    const uniqueReturnCount = new Set(allAssertedCalls.map((oc) => canonicalKeyOfItem(oc.threw ? '__ERR__' : oc.returnVal))).size;
    if (specialPositive) {
      const fVal = paramSchema?.flagSlot ? readSlotValueFromCallArgs(call.argsBefore, paramSchema.flagSlot, call.undefArgIndices) : undefined;
      const hitPrivFlag =
        (paramSchema?.flagSlot?.isBool && fVal === true) ||
        (typeof fVal === 'string' && classifyEnumFlagString(fVal) === 'privileged') ||
        /\b(?:vip|member|express|urgent|rush|weekend|holiday|night|remote)\b/i.test(argsBlob) ||
        bools.includes(true) ||
        tokens.some((t) => argsBlob.includes(t));
      if (hitPrivFlag) {
        if (hasNumericNonPrivPeerCollision()) return false;
        return true;
      }
      if (!anyCallHasBool && uniqueReturnCount >= 2) return true;
      return false;
    }
    if (specialNormal) {
      if (bools.includes(false) || /\b(?:normal|standard|std|regular|weekday|guest)\b/i.test(argsBlob)) return true;
      return bools.length === 0 && uniqueReturnCount >= 2;
    }
    return uniqueReturnCount >= 2 || tokens.some((t) => argsBlob.includes(t));
  }

  return !call.threw && call.numericPerturbKilled !== false;
}

function evaluateCliScriptFallbackRequirements({ spawnedScripts, root, passDoc, frozenFiles, reqs, effectiveAllReqs, contract }) {
  const analyzedAll = effectiveAllReqs.map((r) => analyzeRequirementClauseSemantics(r, effectiveAllReqs, contract));
  const analyzedById = new Map(analyzedAll.map((a) => [a.reqId, a]));
  const remainingUnverified = new Set(reqs.map((r) => r.id));
  const requirementEvidence = {};
  const cliCalls = [];

  for (const spRel of spawnedScripts) {
    const nonCleaningInReqs = reqs.some((r) => {
      const sem = analyzedById.get(r.id);
      return sem && !isSummaryLikeClause(sem) && !sem.isCleaningOrthogonal;
    });
    const spRes = runScriptLevelMutationProbe({
      root,
      passDoc,
      frozenFiles,
      targetScriptRel: spRel,
      reqs,
      verifyPerCallAssertions: nonCleaningInReqs,
    });
    if (spRes.invokedCount > 0 && !spRes.skipWriteSurvived) {
      for (const req of reqs) {
        const sem = analyzedById.get(req.id);
        if (sem?.isCleaningOrthogonal && !spRes.unverifiedReqIds.includes(req.id)) {
          remainingUnverified.delete(req.id);
          requirementEvidence[req.id] = {
            reqId: req.id,
            clause: req.clause,
            kind: req.kind,
            status: 'verified',
            verificationSource: 'executed_test_assertions',
            passedCases: [],
            verifiedScenarios: [{ scenarioId: `cli-${spRel}`, source: 'executed_test_assertions', callee: spRel, assertionVerified: true }],
          };
        }
      }
      if (!spRes.unverifiedReqIds.some((id) => !analyzedById.get(id)?.isCleaningOrthogonal)) {
        const assertedIdxSet = new Set(spRes.assertedCallIndices || []);
        for (const tr of spRes.traceEntries || []) {
          if (nonCleaningInReqs && tr.exitCode === 0 && !assertedIdxSet.has(tr.callIndex)) continue;
          const parsedArgVals = (tr.argv || []).map((a) => {
            const s = String(a || '').trim();
            if (/^-?\d+(?:\.\d+)?$/.test(s)) return Number(s);
            try { return JSON.parse(s); } catch { return s; }
          });
          const rawOut = (tr.writtenFiles?.[0]?.preview || tr.stdout || '').trim();
          let parsedOut = rawOut;
          if (/^-?\d+(?:\.\d+)?$/.test(rawOut)) parsedOut = Number(rawOut);
          else { try { parsedOut = JSON.parse(rawOut); } catch {} }
          cliCalls.push({
            callId: cliCalls.length,
            rel: spRel,
            fnName: 'cli',
            argsBefore: parsedArgVals,
            returnVal: parsedOut,
            threw: tr.exitCode !== 0,
            assertionVerified: true,
            numericPerturbKilled: true,
            matchedCases: [],
          });
        }
      }
    }
  }

  const nonCleaningReqs = reqs.filter((r) => {
    const sem = analyzedById.get(r.id);
    return sem && !isSummaryLikeClause(sem) && !sem.isCleaningOrthogonal;
  });
  if (nonCleaningReqs.length > 0) {
    const uniqueCliCalls = [];
    const seen = new Set();
    for (const c of cliCalls) {
      const sig = `${c.rel}::${c.threw ? 'E' : 'O'}::${JSON.stringify(c.argsBefore)}`;
      if (seen.has(sig)) continue;
      seen.add(sig);
      uniqueCliCalls.push(c);
    }
    const matchedIdsByReq = new Map();
    for (const r of nonCleaningReqs) {
      const dims = analyzedById.get(r.id)?.ruleDimensions || [];
      const hits = uniqueCliCalls.filter((c) => dims.every((d) => callMatchesRuleDimension(c, d, uniqueCliCalls, analyzedAll)));
      if (hits.length > 0) {
        matchedIdsByReq.set(r.id, hits.map((h) => h.callId));
        remainingUnverified.delete(r.id);
        requirementEvidence[r.id] = {
          reqId: r.id,
          clause: r.clause,
          kind: r.kind,
          status: 'verified',
          verificationSource: 'executed_test_assertions',
          passedCases: [],
          verifiedScenarios: hits.map((h, i) => ({ scenarioId: `cli-call-${i}`, source: 'executed_test_assertions', callee: h.rel, inputs: h.argsBefore, observed: h.returnVal, assertionVerified: true })),
        };
      }
    }
    if (matchedIdsByReq.size >= 2) {
      const matchCallToReq = new Map();
      const tryAssign = (rid, vis) => {
        for (const cid of matchedIdsByReq.get(rid) || []) {
          if (vis.has(cid)) continue;
          vis.add(cid);
          if (!matchCallToReq.has(cid) || tryAssign(matchCallToReq.get(cid), vis)) {
            matchCallToReq.set(cid, rid);
            return true;
          }
        }
        return false;
      };
      const assigned = new Set();
      for (const rid of [...matchedIdsByReq.keys()].sort((a, b) => (matchedIdsByReq.get(a)?.length || 0) - (matchedIdsByReq.get(b)?.length || 0))) {
        if (tryAssign(rid, new Set())) assigned.add(rid);
      }
      for (const rid of matchedIdsByReq.keys()) {
        if (!assigned.has(rid)) {
          remainingUnverified.add(rid);
          delete requirementEvidence[rid];
        }
      }
      const genericCliMatched = nonCleaningReqs.filter(
        (r) => !remainingUnverified.has(r.id) && (analyzedById.get(r.id)?.ruleDimensions || []).some((d) => d.type === 'generic_distinct_rule' || d.type === 'boolean_or_enum_branch'),
      );
      if (genericCliMatched.length >= 2) {
        const sharedSameOutRe = /(?:免收|免费|包邮|返回\s*0|返回\s*false|报错|抛错|拒绝|禁止)/;
        const allShareSameOutIntent = genericCliMatched.every((r) => sharedSameOutRe.test(r.clause || ''));
        const uniqCliOuts = new Set(uniqueCliCalls.map((c) => canonicalKeyOfItem(c.threw ? '__THREW__' : c.returnVal)));
        if (!allShareSameOutIntent && uniqCliOuts.size <= 1) {
          for (const r of genericCliMatched.slice(1)) {
            remainingUnverified.add(r.id);
            delete requirementEvidence[r.id];
          }
        }
      }
    }
  }

  for (const r of reqs) {
    if (!isSummaryLikeClause(analyzedById.get(r.id))) continue;
    const subs = reqs.filter((x) => x.id !== r.id && !isSummaryLikeClause(analyzedById.get(x.id)));
    if (subs.length > 0 && subs.every((x) => !remainingUnverified.has(x.id))) {
      remainingUnverified.delete(r.id);
      requirementEvidence[r.id] = { reqId: r.id, clause: r.clause, kind: r.kind, status: 'verified', verificationSource: 'aggregate_of_sub_requirements', passedCases: [], verifiedScenarios: [] };
    }
  }
  return {
    unverifiedReqIds: [...remainingUnverified],
    behaviorFailedReqIds: [],
    behaviorFailures: [],
    requirementEvidence,
    oracleInfo: null,
    runtimeTraceSummary: null,
  };
}

function runSandboxOutputMutationProbe({
  root,
  passDoc,
  frozenFiles,
  candidateBusinessArtifacts,
  allArtifactsAreStaticConstants = false,
  executedTestSources = [],
  reqs,
  allReqs = null,
  contract = null,
}) {
  const effectiveAllReqs = Array.isArray(allReqs) && allReqs.length > 0 ? allReqs : reqs;
  if (allArtifactsAreStaticConstants) {
    return {
      unverifiedReqIds: [],
      behaviorFailedReqIds: [],
      behaviorFailures: [],
      requirementEvidence: {},
      oracleInfo: null,
      runtimeTraceSummary: null,
    };
  }
  const allFrozenRels = Object.keys(frozenFiles || {});
  if (allFrozenRels.length === 0 || !Array.isArray(passDoc?.command) || passDoc.command.length < 1) {
    return {
      unverifiedReqIds: reqs.map((r) => r.id),
      behaviorFailedReqIds: [],
      behaviorFailures: [],
      requirementEvidence: {},
      oracleInfo: null,
      runtimeTraceSummary: null,
    };
  }

  const wrappableModules = [];
  for (const rel of candidateBusinessArtifacts) {
    const info = inspectWrappableModule(root, rel);
    if (info) wrappableModules.push(info);
  }
  if (wrappableModules.length === 0) {
    const spawnedScripts = extractSpawnedProjectScripts(root, executedTestSources, frozenFiles);
    if (spawnedScripts.length === 0) {
      return {
        unverifiedReqIds: reqs.map((r) => r.id),
        behaviorFailedReqIds: [],
        behaviorFailures: [],
        requirementEvidence: {},
        oracleInfo: null,
        runtimeTraceSummary: null,
      };
    }
    return evaluateCliScriptFallbackRequirements({ spawnedScripts, root, passDoc, frozenFiles, reqs, effectiveAllReqs, contract });
  }

  const copyPlan = selectSandboxCopyFileSet({
    root,
    frozenFiles,
    focusRelPaths: [
      ...(passDoc?.executedTestFiles || []),
      ...wrappableModules.map((m) => m.rel),
    ].filter(Boolean),
  });

  const mutSb = mkdtempSync(join(tmpdir(), 'studio-mut-probe-'));
  const sbNodeModules = join(mutSb, 'node_modules');
  let junctionMounted = false;
  const failedReqSet = new Set();
  const behaviorFailedReqSet = new Set();
  const behaviorFailures = [];
  const requirementEvidence = {};
  let oracleInfo = null;
  let runtimeTraceSummary = null;

  try {
    for (const rel of copyPlan.files) {
      const sIn = resolveInside(root, rel);
      const dIn = resolveInside(mutSb, rel);
      if (!sIn || !dIn || !existsSync(sIn.abs)) continue;
      mkdirSync(dirname(dIn.abs), { recursive: true });
      copyFileSync(sIn.abs, dIn.abs);
    }

    const srcNodeModules = join(root, 'node_modules');
    if (existsSync(srcNodeModules) && !existsSync(sbNodeModules)) {
      symlinkSync(srcNodeModules, sbNodeModules, 'junction');
      junctionMounted = true;
    }

    const cfgPath = join(mutSb, '__studio_probe_config.json');
    const traceFile = join(mutSb, '__studio_trace.jsonl');
    const counterFile = join(mutSb, '__studio_call_counter.txt');
    const trigFile = join(mutSb, '__studio_mut_triggered.flag');
    const v8CovDir = join(mutSb, '__studio_v8_cov');

    const origPathByRel = new Map();
    for (const mod of wrappableModules) {
      const targetFull = join(mutSb, mod.rel);
      const origBackupName = `__studio_orig_${basename(mod.rel)}`;
      const origBackupFull = join(dirname(targetFull), origBackupName);
      renameSync(targetFull, origBackupFull);
      origPathByRel.set(mod.rel, origBackupFull);
      writeFileSync(targetFull, buildProbeWrapperSource(mod, origBackupName, cfgPath), 'utf8');
    }

    const normRootLower = root.replace(/\\/g, '/').toLowerCase();
    const cmd0 = passDoc.command[0];
    const mappedArgs = passDoc.command.slice(1).map((arg) => {
      const s = String(arg);
      const sNorm = s.replace(/\\/g, '/');
      if (sNorm.toLowerCase().startsWith(normRootLower + '/') || sNorm.toLowerCase() === normRootLower) {
        return join(mutSb, relative(root, s));
      }
      return s;
    });

    const execSandboxPassCommand = (mode, targetCallIds = null, captureCov = false) => {
      rmSync(traceFile, { force: true });
      rmSync(counterFile, { force: true });
      rmSync(trigFile, { force: true });
      writeFileSync(cfgPath, JSON.stringify({ mode, targetCallIds, traceFile, counterFile, trigFile }), 'utf8');
      const env = { ...process.env };
      delete env.NODE_TEST_CONTEXT;
      if (captureCov) {
        mkdirSync(v8CovDir, { recursive: true });
        env.NODE_V8_COVERAGE = v8CovDir;
      } else {
        delete env.NODE_V8_COVERAGE;
      }
      const r = spawnCommandCrossPlatform(cmd0, mappedArgs, { cwd: mutSb, env, encoding: 'utf8', windowsHide: true, timeout: 15_000 });
      return { status: r.status ?? 1, triggered: existsSync(trigFile), survived: (r.status ?? 1) === 0 };
    };

    const traceRun = execSandboxPassCommand('trace', null, true);
    if (traceRun.status !== 0) {
      return {
        unverifiedReqIds: reqs.map((r) => r.id),
        behaviorFailedReqIds: [],
        behaviorFailures: [],
        requirementEvidence: {},
        oracleInfo: null,
        runtimeTraceSummary: null,
      };
    }

    const v8UncoveredBranches = collectV8UncoveredBranches(v8CovDir, origPathByRel);
    const traceCalls = existsSync(traceFile)
      ? readFileSync(traceFile, 'utf8')
          .trim()
          .split(/\r?\n/)
          .filter(Boolean)
          .map((line) => JSON.parse(line))
      : [];

    if (traceCalls.length === 0) {
      const spawnedScripts = extractSpawnedProjectScripts(root, executedTestSources, frozenFiles);
      if (spawnedScripts.length === 0) {
        return {
          unverifiedReqIds: reqs.map((r) => r.id),
          behaviorFailedReqIds: [],
          behaviorFailures: [],
          requirementEvidence: {},
          oracleInfo: null,
          runtimeTraceSummary: null,
        };
      }
      return evaluateCliScriptFallbackRequirements({ spawnedScripts, root, passDoc, frozenFiles, reqs, effectiveAllReqs, contract });
    }

    const normalCalls = traceCalls.filter((c) => !c.threw);
    const repeatCallIds = new Set();
    const seenCallSig = new Map();
    for (const c of normalCalls) {
      const sig = `${c.rel}::${c.fnName}::${JSON.stringify(c.argsBefore)}`;
      if (seenCallSig.has(sig)) {
        repeatCallIds.add(seenCallSig.get(sig));
        repeatCallIds.add(c.callId);
      } else {
        seenCallSig.set(sig, c.callId);
      }
    }

    const callToCasesMap = mapTraceCallsToTestCases(traceCalls, executedTestSources, root);
    const strListCall = normalCalls.find(
      (c) =>
        Array.isArray(c.argsBefore) &&
        c.argsBefore.length === 1 &&
        Array.isArray(c.argsBefore[0]) &&
        c.argsBefore[0].every((x) => typeof x === 'string') &&
        Array.isArray(c.returnVal) &&
        c.returnVal.every((x) => typeof x === 'string'),
    );
    let directStrProbe = null;
    if (strListCall && origPathByRel.has(strListCall.rel)) {
      const validPool = [];
      for (const c of normalCalls) {
        if (c.rel === strListCall.rel && c.fnName === strListCall.fnName && Array.isArray(c.returnVal)) {
          for (const item of c.returnVal) {
            if (typeof item === 'string' && item.trim().length > 0 && !validPool.includes(item)) validPool.push(item);
          }
        }
      }
      if (validPool.length === 0 && Array.isArray(strListCall.argsBefore[0])) {
        for (const item of strListCall.argsBefore[0]) {
          if (typeof item === 'string' && item.trim().length > 0 && !validPool.includes(item)) validPool.push(item);
        }
      }
      const t1 = validPool[0] || 'ALPHA';
      const t2 = validPool[1] || `${t1}_2`;
      const origModUrl = pathToFileURL(origPathByRel.get(strListCall.rel)).href;
      const directScriptPath = join(mutSb, '__studio_direct_counterexample.mjs');
      writeFileSync(
        directScriptPath,
        `import * as mod from ${JSON.stringify(origModUrl)};
const fnName = ${JSON.stringify(strListCall.fnName)};
const resolveTargetFn = (m, name) => {
  if (typeof m[name] === 'function') return m[name];
  if (name.includes('.')) {
    const [objK, mK] = name.split('.');
    if (m[objK] && typeof m[objK][mK] === 'function') return m[objK][mK].bind(m[objK]);
  }
  if (m.default && typeof m.default[name] === 'function') return m.default[name].bind(m.default);
  if (name === 'default' && typeof m.default === 'function') return m.default;
  return null;
};
const fn = resolveTargetFn(mod, fnName);
const t1 = ${JSON.stringify(t1)};
const t2 = ${JSON.stringify(t2)};
if (!fn) { console.log(JSON.stringify({ skipped: true })); process.exit(0); }
const res = { blankOk: false, dedupOk: false, immutOk: false };
try {
  const bOut = await fn(['', '   ', '\\t\\n', t1, '  ', t2]);
  res.blankOk = Array.isArray(bOut) && bOut.every((x) => typeof x === 'string' && x.trim().length > 0) && bOut.includes(t1) && bOut.includes(t2);
} catch {}
try {
  const dOut = await fn([t1, t2, t1]);
  res.dedupOk = Array.isArray(dOut) && dOut.filter((x) => x === t1).length === 1 && dOut.includes(t2);
} catch {}
try {
  const raw = ['  ', t1, t1];
  const snap = [...raw];
  await fn(raw);
  await fn(Object.freeze([...raw]));
  res.immutOk = JSON.stringify(raw) === JSON.stringify(snap);
} catch {}
console.log(JSON.stringify(res));
`,
        'utf8',
      );
      const directPermArgs = supportsNodePermissionFlag() ? ['--permission', '--allow-fs-read=*'] : [];
      const dr = spawnSync(process.execPath, [...directPermArgs, directScriptPath], { cwd: mutSb, encoding: 'utf8', windowsHide: true, timeout: 8_000 });
      if (dr.status === 0 && dr.stdout) {
        try {
          const parsedDirect = JSON.parse(dr.stdout.trim().split(/\r?\n/).pop());
          if (!parsedDirect?.skipped) directStrProbe = parsedDirect;
        } catch {}
      }
    }

    const mutationCache = new Map();
    const runCachedSelectiveMutation = (mode, callIds) => {
      const sortedIds = [...new Set(callIds)].sort((a, b) => a - b);
      const key = `${mode}:${sortedIds.join(',')}`;
      if (mutationCache.has(key)) return mutationCache.get(key);
      const res = execSandboxPassCommand(mode, sortedIds, false);
      mutationCache.set(key, res);
      return res;
    };

    const codeBlob = executedTestSources.map((s) => stripCommentsAndTestTitles(s)).join('\n');
    const hasFileHashImmutCheck = /createHash\s*\(\s*['"]sha256['"]\s*\)[\s\S]{0,400}readFileSync/i.test(codeBlob);
    const analyzedAll = effectiveAllReqs.map((r) => analyzeRequirementClauseSemantics(r, effectiveAllReqs, contract));
    const analyzedById = new Map(analyzedAll.map((a) => [a.reqId, a]));

    const nonCleaningReqs = reqs.filter((r) => {
      const a = analyzedById.get(r.id);
      return a && !isSummaryLikeClause(a) && !a.isCleaningOrthogonal;
    });

    const assertedCalls = [];
    if (nonCleaningReqs.length > 0) {
      const uniqueSigToCallIds = new Map();
      for (const c of traceCalls) {
        const sig = `${c.rel}::${c.fnName}::${c.threw ? 'ERR' : 'OK'}::${JSON.stringify(c.argsBefore)}::${JSON.stringify(c.undefArgIndices || [])}`;
        if (!uniqueSigToCallIds.has(sig)) uniqueSigToCallIds.set(sig, { rep: c, ids: [] });
        uniqueSigToCallIds.get(sig).ids.push(c.callId);
      }
      const allGroups = [...uniqueSigToCallIds.values()];
      let uniqueGroups = allGroups;
      if (allGroups.length > 32) {
        const picked = [];
        const pickedIdx = new Set();
        const buckets = new Map();
        for (let gi = 0; gi < allGroups.length; gi++) {
          const g = allGroups[gi];
          const bKey = `${g.rep.rel}::${g.rep.fnName}::${g.rep.threw ? 'E' : 'O'}::${canonicalKeyOfItem(g.rep.returnVal)}::${JSON.stringify(extractAllBooleansFromValue(g.rep.argsBefore))}`;
          if (!buckets.has(bKey)) {
            buckets.set(bKey, gi);
            picked.push(g);
            pickedIdx.add(gi);
            if (picked.length >= 32) break;
          }
        }
        for (let gi = 0; gi < allGroups.length && picked.length < 32; gi++) {
          if (!pickedIdx.has(gi)) picked.push(allGroups[gi]);
        }
        uniqueGroups = picked;
      }
      for (const grp of uniqueGroups) {
        const c = grp.rep;
        let assertionVerified = false;
        let numericPerturbKilled = null;
        if (c.threw) {
          const sup = runCachedSelectiveMutation('suppress_throw', grp.ids);
          assertionVerified = sup.triggered && !sup.survived;
        } else {
          const mut = runCachedSelectiveMutation('wrong_content', grp.ids);
          assertionVerified = mut.triggered && !mut.survived;
          if (assertionVerified && extractAllFiniteNumbersFromValue(c.returnVal, [], 0, null).length > 0) {
            const pMut = runCachedSelectiveMutation('perturb_numeric', grp.ids);
            numericPerturbKilled = !pMut.triggered ? null : !pMut.survived;
          }
        }
        if (assertionVerified) {
          const matchedCases = [...new Set(grp.ids.flatMap((id) => callToCasesMap.get(id) || []))];
          assertedCalls.push({
            ...c,
            groupCallIds: grp.ids,
            assertionVerified: true,
            numericPerturbKilled,
            matchedCases,
          });
        }
      }
    }

    runtimeTraceSummary = {
      totalCalls: traceCalls.length,
      normalCalls: normalCalls.length,
      assertedCallsCount: assertedCalls.length,
      uncoveredBranchesCount: v8UncoveredBranches.length,
      v8UncoveredBranches: v8UncoveredBranches.slice(0, 12),
    };

    const callToScenario = (c, idx, source = 'executed_test_assertions') => ({
      scenarioId: `${source === 'executed_test_assertions' ? 'test-call' : 'probe'}-${idx}`,
      source,
      testCase: c.matchedCases?.[0] || null,
      testCases: c.matchedCases || [],
      callee: `${c.rel}:${c.fnName}`,
      inputs: c.argsBefore,
      observed: c.threw ? '__THREW_ERROR__' : c.returnVal,
      assertionVerified: true,
    });

    const gapReqsForOracle = [];

    const origSrcCache = new Map();
    for (const [rel, absPath] of origPathByRel.entries()) {
      try {
        origSrcCache.set(rel, readFileSync(absPath, 'utf8'));
      } catch {}
    }
    const callsByFnKey = new Map();
    for (const c of assertedCalls.length > 0 ? assertedCalls : normalCalls) {
      const fk = `${c.rel}:${c.fnName}`;
      if (!callsByFnKey.has(fk)) callsByFnKey.set(fk, []);
      callsByFnKey.get(fk).push(c);
    }
    const paramSchemaByFn = new Map();
    for (const [fk, fnCalls] of callsByFnKey.entries()) {
      const sepIdx = fk.lastIndexOf(':');
      const rel = fk.slice(0, sepIdx);
      const fnName = fk.slice(sepIdx + 1);
      const schema = inferFunctionParameterRoles(fnName, origSrcCache.get(rel) || '', fnCalls, analyzedAll);
      if (schema) paramSchemaByFn.set(fk, schema);
    }
    const coreReqSemList = analyzedAll.filter((a) => !isSummaryLikeClause(a) && !a.isCleaningOrthogonal);
    const reqNeedsPrivileged = coreReqSemList.some((a) => a.subjectRole === 'privileged');
    const reqNeedsNonMoneyMetric = coreReqSemList.some((a) => a.unitHint && a.unitHint !== 'money');
    let primaryFnKey = null;
    let primaryFnScore = -1;
    let multiModel = null;
    const candidateFnEntries = [...callsByFnKey.entries()].map(([fk, fnCalls]) => {
      const schema = paramSchemaByFn.get(fk) || null;
      const fnAsserted = assertedCalls.filter((c) => `${c.rel}:${c.fnName}` === fk);
      const hasNumericRet = fnCalls.some((c) => !c.threw && typeof c.returnVal === 'number' && Number.isFinite(c.returnVal));
      const candidateModel = schema ? buildMultiParamRuleModel(analyzedAll, schema, fnAsserted, contract) : null;
      let score = 0;
      if (hasNumericRet) score += 100;
      if (schema) {
        score += 50;
        if (!schema.ambiguous && schema.baseSlot && schema.metricSlot) score += 200;
        if (reqNeedsPrivileged && schema.flagSlot) score += 400;
        if (reqNeedsNonMoneyMetric && !schema.sharedAmountAndMetric && !schema.ambiguous) score += 300;
        if (candidateModel) {
          score += 600;
          if (candidateModel.canSynthesizeOracle) score += 250;
        }
      }
      score += Math.min(fnCalls.length, 50);
      return { fk, score, schema, fnAsserted, candidateModel };
    }).sort((a, b) => b.score - a.score);

    const bestCandidate = candidateFnEntries[0] || null;
    if (bestCandidate && bestCandidate.score > primaryFnScore) {
      primaryFnScore = bestCandidate.score;
      primaryFnKey = bestCandidate.fk;
      multiModel = bestCandidate.candidateModel;
    }
    const primaryFnAssertedCalls = primaryFnKey ? assertedCalls.filter((c) => `${c.rel}:${c.fnName}` === primaryFnKey) : assertedCalls;

    for (const req of reqs) {
      const sem = analyzedById.get(req.id) || analyzeRequirementClauseSemantics(req, effectiveAllReqs, contract);
      if (isSummaryLikeClause(sem)) continue;

      const isImmutClause =
        req.kind === 'immutability_preserve_data' ||
        (/(?:不改动|不能改动|不得改动|不能修改|不得修改|不改变|不能改变).*(?:原|输入)/.test(req.clause || '') &&
          !/(?:输出|返回).*0\s*冲突/.test(req.clause || ''));

      if (isImmutClause) {
        let okImmut = true;
        const mutatedInTrace = normalCalls.some((c) => JSON.stringify(c.argsBefore) !== JSON.stringify(c.argsAfter));
        if (mutatedInTrace || (directStrProbe && !directStrProbe.immutOk)) {
          okImmut = false;
        } else if (!hasFileHashImmutCheck) {
          const refInputCalls = normalCalls
            .filter((c) => Array.isArray(c.argsBefore?.[0]) || (c.argsBefore?.[0] && typeof c.argsBefore[0] === 'object'))
            .map((c) => c.callId);
          if (refInputCalls.length > 0) {
            const mutInRes = runCachedSelectiveMutation('mutate_input', refInputCalls);
            if (mutInRes.triggered && mutInRes.survived) okImmut = false;
          } else if (normalCalls.length === 0) {
            okImmut = false;
          }
        }
        if (!okImmut) {
          failedReqSet.add(req.id);
          requirementEvidence[req.id] = {
            reqId: req.id,
            clause: req.clause,
            kind: req.kind,
            status: 'unverified',
            verificationSource: 'unverified',
            passedCases: [],
            verifiedScenarios: [],
            gapReason: '缺少有效的原输入不可变前后对比或变异验证证据',
          };
        } else {
          const matchedCalls = normalCalls.slice(0, 4);
          const matchedCases = [...new Set(matchedCalls.flatMap((c) => callToCasesMap.get(c.callId) || []))];
          requirementEvidence[req.id] = {
            reqId: req.id,
            clause: req.clause,
            kind: req.kind,
            status: 'verified',
            verificationSource: 'executed_test_assertions',
            passedCases: matchedCases,
            verifiedScenarios: matchedCalls.map((c, i) => callToScenario({ ...c, matchedCases: callToCasesMap.get(c.callId) || [] }, i)),
          };
        }
        continue;
      }

      if (req.kind === 'filter_or_constraint' && BLANK_CLAUSE_RE.test(req.clause || '')) {
        const blankCalls = normalCalls.filter((c) => Array.isArray(c.argsBefore) && c.argsBefore.some((a) => runtimeValueContainsBlankString(a)));
        let okBlank = true;
        if (
          blankCalls.length === 0 ||
          blankCalls.some((c) => Array.isArray(c.returnVal) && runtimeValueContainsBlankString(c.returnVal)) ||
          (directStrProbe && !directStrProbe.blankOk)
        ) {
          okBlank = false;
        } else {
          const blankCallIds = blankCalls.map((c) => c.callId);
          const injBlank = runCachedSelectiveMutation('inject_blank', blankCallIds);
          const wrongOnBlank = runCachedSelectiveMutation('wrong_content', blankCallIds);
          if (!injBlank.triggered || injBlank.survived || (wrongOnBlank.triggered && wrongOnBlank.survived)) {
            okBlank = false;
          }
        }
        if (!okBlank) {
          failedReqSet.add(req.id);
          requirementEvidence[req.id] = {
            reqId: req.id,
            clause: req.clause,
            kind: req.kind,
            status: 'unverified',
            verificationSource: 'unverified',
            passedCases: [],
            verifiedScenarios: [],
            gapReason: '缺少针对含空白输入的精确输出过滤断言或未通过空白注入变异核验',
          };
        } else {
          const matchedCases = [...new Set(blankCalls.flatMap((c) => callToCasesMap.get(c.callId) || []))];
          requirementEvidence[req.id] = {
            reqId: req.id,
            clause: req.clause,
            kind: req.kind,
            status: 'verified',
            verificationSource: 'executed_test_assertions',
            passedCases: matchedCases,
            verifiedScenarios: blankCalls.map((c, i) => callToScenario({ ...c, matchedCases: callToCasesMap.get(c.callId) || [] }, i)),
          };
        }
        continue;
      }

      if (req.kind === 'idempotency_no_duplicate') {
        const dedupCalls = normalCalls.filter(
          (c) =>
            (Array.isArray(c.argsBefore) && c.argsBefore.some((a) => runtimeValueContainsNonBlankDuplicate(a))) ||
            repeatCallIds.has(c.callId),
        );
        let okDedup = true;
        if (
          dedupCalls.length === 0 ||
          dedupCalls.some((c) => runtimeArrayHasExactNonBlankDuplicate(c.returnVal)) ||
          (directStrProbe && !directStrProbe.dedupOk)
        ) {
          okDedup = false;
        } else {
          const dedupCallIds = dedupCalls.map((c) => c.callId);
          const injDup = runCachedSelectiveMutation('inject_duplicate', dedupCallIds);
          const wrongOnDedup = runCachedSelectiveMutation('wrong_content', dedupCallIds);
          if (!injDup.triggered || injDup.survived || (wrongOnDedup.triggered && wrongOnDedup.survived)) {
            okDedup = false;
          }
        }
        if (!okDedup) {
          failedReqSet.add(req.id);
          requirementEvidence[req.id] = {
            reqId: req.id,
            clause: req.clause,
            kind: req.kind,
            status: 'unverified',
            verificationSource: 'unverified',
            passedCases: [],
            verifiedScenarios: [],
            gapReason: '缺少针对重复输入的精确去重断言或未通过重复注入变异核验',
          };
        } else {
          const matchedCases = [...new Set(dedupCalls.flatMap((c) => callToCasesMap.get(c.callId) || []))];
          requirementEvidence[req.id] = {
            reqId: req.id,
            clause: req.clause,
            kind: req.kind,
            status: 'verified',
            verificationSource: 'executed_test_assertions',
            passedCases: matchedCases,
            verifiedScenarios: dedupCalls.map((c, i) => callToScenario({ ...c, matchedCases: callToCasesMap.get(c.callId) || [] }, i)),
          };
        }
        continue;
      }

      const multiRule = multiModel?.rulesByReqId?.get(req.id) || null;
      if (multiModel && multiRule) {
        const ps = multiModel.paramSchema;
        if (ps.ambiguous || !ps.baseSlot || !ps.metricSlot || (multiRule.effectiveSubjectRole === 'privileged' && !ps.flagSlot)) {
          requirementEvidence[req.id] = {
            reqId: req.id,
            clause: req.clause,
            kind: req.kind,
            status: 'unverified',
            verificationSource: 'unverified',
            passedCases: [],
            verifiedScenarios: [],
            gapReason: `多参数业务函数参数角色存在歧义，无法可靠区分「${req.clause}」对应的基数、条件度量或身份字段`,
          };
          continue;
        }
        const premiseHits = [];
        const mismatchedHits = [];
        for (const c of primaryFnAssertedCalls) {
          if (c.threw || c.numericPerturbKilled === false) continue;
          const bVal = readSlotValueFromCallArgs(c.argsBefore, ps.baseSlot, c.undefArgIndices);
          const mVal = readSlotValueFromCallArgs(c.argsBefore, ps.metricSlot, c.undefArgIndices);
          if (typeof bVal !== 'number' || !Number.isFinite(bVal) || bVal <= 0) continue;
          if (typeof mVal !== 'number' || !Number.isFinite(mVal)) continue;
          const fVal = ps.flagSlot ? readSlotValueFromCallArgs(c.argsBefore, ps.flagSlot, c.undefArgIndices) : undefined;
          const isPrivCall = ps.flagSlot?.isBool
            ? Boolean(fVal)
            : typeof fVal === 'string' && classifyEnumFlagString(fVal) === 'privileged';
          if (multiRule.effectiveSubjectRole === 'privileged' && !isPrivCall) continue;
          if (multiRule.effectiveSubjectRole === 'normal' && isPrivCall) continue;
          if (!metricValueMatchesRule(mVal, multiRule)) continue;

          const overriddenByHigherPrio = multiModel.rules.some((other) => {
            if (other === multiRule || other.priority <= multiRule.priority) return false;
            if (other.effectiveSubjectRole === 'privileged' && !isPrivCall) return false;
            if (other.effectiveSubjectRole === 'normal' && isPrivCall) return false;
            return metricValueMatchesRule(mVal, other);
          });
          if (overriddenByHigherPrio) continue;

          if (multiRule.expectedOutcome) {
            const exp = evalRuleExpectedOutcome(multiRule.expectedOutcome, bVal, multiModel.outputMode);
            if (exp !== null && !observedMatchesExpectedNumeric(c.returnVal, exp)) {
              mismatchedHits.push({ call: c, expected: exp, observed: c.returnVal });
              continue;
            }
          }
          if (multiRule.effectiveSubjectRole === 'privileged' && multiRule.diffRanges.length > 0) {
            if (!multiRule.diffRanges.some((dr) => metricValueMatchesRange(mVal, dr))) continue;
          }
          premiseHits.push({ call: c, baseVal: bVal, metricVal: mVal, isPrivCall });
        }

        if (mismatchedHits.length > 0) {
          behaviorFailedReqSet.add(req.id);
          const failEntries = mismatchedHits.map((mh, idx) => {
            const detail = `已执行测试实测结果与需求「${req.clause}」独立预期矛盾: inputs=${JSON.stringify(mh.call.argsBefore)}, expected=${mh.expected}, observed=${mh.observed}`;
            behaviorFailures.push({
              probeId: `req-mismatch-${req.id}-${idx}`,
              coversReqIds: [req.id],
              ruleDesc: req.clause,
              input: mh.call.argsBefore,
              expected: mh.expected,
              observed: mh.observed,
              detail,
            });
            return {
              code: 'REQUIREMENT_EXPECTATION_MISMATCH',
              probeId: `req-mismatch-${req.id}-${idx}`,
              ruleDesc: req.clause,
              input: mh.call.argsBefore,
              expected: mh.expected,
              observed: mh.observed,
              detail,
            };
          });
          requirementEvidence[req.id] = {
            reqId: req.id,
            clause: req.clause,
            kind: req.kind,
            status: 'failed',
            verificationSource: 'executed_test_assertions',
            passedCases: [],
            verifiedScenarios: [],
            failures: failEntries,
            gapReason: failEntries.map((x) => x.detail).join('；'),
          };
          continue;
        }

        const missingExactBounds = (multiRule.requiredExactBounds || []).filter(
          (b) => !premiseHits.some((h) => Math.abs(h.metricVal - b) <= 1e-9),
        );
        const missingNormalForSharedAny =
          multiModel.hasPrivilegedRule &&
          multiRule.effectiveSubjectRole === 'any' &&
          multiRule.eventPhase !== 'after' &&
          !premiseHits.some((h) => !h.isPrivCall);
        const missingPrivForAfterGuard =
          multiModel.hasPrivilegedRule &&
          multiRule.eventPhase === 'after' &&
          (!multiModel.canSynthesizeOracle || Boolean(contract?.readOnly)) &&
          !premiseHits.some((h) => h.isPrivCall);

        if (premiseHits.length > 0 && missingExactBounds.length === 0 && !missingNormalForSharedAny && !missingPrivForAfterGuard) {
          const matchingCalls = premiseHits.map((h) => h.call);
          const matchedCases = [...new Set(matchingCalls.flatMap((c) => c.matchedCases || []))];
          requirementEvidence[req.id] = {
            reqId: req.id,
            clause: req.clause,
            kind: req.kind,
            status: 'verified',
            verificationSource: 'executed_test_assertions',
            passedCases: matchedCases,
            verifiedScenarios: matchingCalls.map((c, i) => callToScenario(c, i)),
            _matchedCallIds: matchingCalls.map((c) => c.callId),
          };
        } else {
          gapReqsForOracle.push(req);
          const gapReason =
            missingExactBounds.length > 0
              ? `需求「${req.clause}」缺少临界等号边界 (${missingExactBounds.join(', ')}) 的精确断言覆盖`
              : missingNormalForSharedAny
                ? `需求「${req.clause}」仅由特权身份样本覆盖，缺少普通身份下的独立实测验证`
                : missingPrivForAfterGuard
                  ? `需求「${req.clause}」缺少特权身份在失效/开始后边界的归零实测覆盖`
                  : multiRule.effectiveSubjectRole === 'privileged' && multiRule.diffRanges.length > 0
                    ? `需求「${req.clause}」缺少在普通用户会产生差异结果的区分区间内验证特权生效的对照测试`
                    : `现有已断言实测场景中缺少按准确参数角色与预期结果覆盖「${req.clause}」的有效输入与读回断言`;
          requirementEvidence[req.id] = {
            reqId: req.id,
            clause: req.clause,
            kind: req.kind,
            status: 'unverified',
            verificationSource: 'unverified',
            passedCases: [],
            verifiedScenarios: [],
            gapReason,
          };
        }
        continue;
      }

      const dims = sem.ruleDimensions || [];
      const matchingCalls = assertedCalls.filter((c) => {
        const cSchema = paramSchemaByFn.get(`${c.rel}:${c.fnName}`) || null;
        return dims.every((dim) => callMatchesRuleDimension(c, dim, assertedCalls, analyzedAll, cSchema));
      });
      if (matchingCalls.length > 0) {
        const matchedCases = [...new Set(matchingCalls.flatMap((c) => c.matchedCases || []))];
        requirementEvidence[req.id] = {
          reqId: req.id,
          clause: req.clause,
          kind: req.kind,
          status: 'verified',
          verificationSource: 'executed_test_assertions',
          passedCases: matchedCases,
          verifiedScenarios: matchingCalls.map((c, i) => callToScenario(c, i)),
          _matchedCallIds: matchingCalls.map((c) => c.callId),
        };
      } else {
        gapReqsForOracle.push(req);
        const dimSummary = dims.map((d) => d.type).join('+');
        requirementEvidence[req.id] = {
          reqId: req.id,
          clause: req.clause,
          kind: req.kind,
          status: 'unverified',
          verificationSource: 'unverified',
          passedCases: [],
          verifiedScenarios: [],
          gapReason: `现有已断言实测场景中缺少覆盖「${req.clause}」(${dimSummary || 'rule'})的真实输入、精确断言与读回结果`,
        };
      }
    }

    if (nonCleaningReqs.length >= 2) {
      const matchedNonCleaning = nonCleaningReqs.filter((r) => requirementEvidence[r.id]?.status === 'verified');
      if (matchedNonCleaning.length >= 2) {
        const adj = new Map();
        for (const r of matchedNonCleaning) {
          adj.set(r.id, requirementEvidence[r.id]._matchedCallIds || []);
        }
        const matchCallToReq = new Map();
        const tryAssign = (reqId, visited) => {
          for (const cid of adj.get(reqId) || []) {
            if (visited.has(cid)) continue;
            visited.add(cid);
            if (!matchCallToReq.has(cid) || tryAssign(matchCallToReq.get(cid), visited)) {
              matchCallToReq.set(cid, reqId);
              return true;
            }
          }
          return false;
        };
        const orderedReqs = [...matchedNonCleaning].sort((a, b) => (adj.get(a.id)?.length || 0) - (adj.get(b.id)?.length || 0));
        const assignedReqIds = new Set();
        for (const r of orderedReqs) {
          if (tryAssign(r.id, new Set())) assignedReqIds.add(r.id);
        }
        for (const r of matchedNonCleaning) {
          if (!assignedReqIds.has(r.id)) {
            if (!gapReqsForOracle.some((g) => g.id === r.id)) gapReqsForOracle.push(r);
            requirementEvidence[r.id] = {
              reqId: r.id,
              clause: r.clause,
              kind: r.kind,
              status: 'unverified',
              verificationSource: 'unverified',
              passedCases: [],
              verifiedScenarios: [],
              gapReason: `合同含 ${nonCleaningReqs.length} 条独立业务规则，但独立区分的已断言调用无法一一覆盖每条规则，禁止拿同一条无关测试重复给多条规则作证`,
            };
          }
        }
      }

      const stillMatched = nonCleaningReqs.filter((r) => requirementEvidence[r.id]?.status === 'verified');
      const genericStillMatched = stillMatched.filter((r) =>
        (analyzedById.get(r.id)?.ruleDimensions || []).some((d) => d.type === 'generic_distinct_rule' || d.type === 'boolean_or_enum_branch'),
      );
      if (genericStillMatched.length >= 2) {
        const matchedCallsFlat = [...new Set(genericStillMatched.flatMap((r) => requirementEvidence[r.id]?._matchedCallIds || []))]
          .map((cid) => assertedCalls.find((c) => c.callId === cid))
          .filter(Boolean);
        const uniqueObservedOutputs = new Set(matchedCallsFlat.map((c) => canonicalKeyOfItem(c.threw ? '__THREW__' : c.returnVal)));
        const sharedSameOutRe = /(?:免收|免费|包邮|返回\s*0|返回\s*false|报错|抛错|拒绝|禁止)/;
        const allShareSameOutIntent = genericStillMatched.every((r) => sharedSameOutRe.test(r.clause || ''));
        const calledFns = new Set(matchedCallsFlat.map((c) => `${c.rel}:${c.fnName}`));
        const defensiveGuardRe = /\b(?:typeof|isFinite|isNaN|isArray|invalid|TypeError|RangeError|Error)\b|===?\s*(?:null|undefined)|!\s*[A-Za-z_$][\w$]*\s*(?:\|\||&&|\))/;
        const substantialUncovered = v8UncoveredBranches.filter(
          (b) =>
            calledFns.has(`${b.rel}:${b.fnName}`) &&
            /\breturn\b|=>/.test(b.snippet) &&
            !/^\s*catch\b/.test(b.snippet) &&
            !defensiveGuardRe.test(b.context || b.snippet),
        );
        if ((!allShareSameOutIntent && uniqueObservedOutputs.size <= 1) || substantialUncovered.length > 0) {
          for (const r of genericStillMatched.slice(1)) {
            if (!gapReqsForOracle.some((g) => g.id === r.id)) gapReqsForOracle.push(r);
            requirementEvidence[r.id] = {
              reqId: r.id,
              clause: r.clause,
              kind: r.kind,
              status: 'unverified',
              verificationSource: 'unverified',
              passedCases: [],
              verifiedScenarios: [],
              gapReason:
                substantialUncovered.length > 0
                  ? `被测业务函数存在 ${substantialUncovered.length} 个未执行的业务返回分支 (${substantialUncovered[0].snippet})，测试未覆盖全部业务规则分支`
                  : `合同含 ${nonCleaningReqs.length} 条独立业务规则，但所有已断言调用仅产生 1 种相同返回值，缺乏区分多条规则差异行为的实测证据`,
            };
          }
        }
      }
    }

    if (!contract?.readOnly) {
      const oracle = synthesizeDeterministicNumericOracle(analyzedAll, contract);
      const numericTargetCall = normalCalls.find(
        (c) =>
          Array.isArray(c.argsBefore) &&
          c.argsBefore.length === 1 &&
          typeof c.argsBefore[0] === 'number' &&
          typeof c.returnVal === 'number' &&
          origPathByRel.has(c.rel),
      );
      if (oracle && numericTargetCall) {
        const baselineCallsForCalib = assertedCalls.filter(
          (c) =>
            !c.threw &&
            c.rel === numericTargetCall.rel &&
            c.fnName === numericTargetCall.fnName &&
            Array.isArray(c.argsBefore) &&
            c.argsBefore.length === 1 &&
            typeof c.argsBefore[0] === 'number' &&
            typeof c.returnVal === 'number',
        );
        const nonTrivialBaseline = baselineCallsForCalib.filter((c) => c.argsBefore[0] > 0 && Math.abs(c.argsBefore[0] - c.returnVal) > 1e-9);
        const matchedNonTrivial = nonTrivialBaseline.filter((c) => {
          const o = oracle.evalFn(c.argsBefore[0]);
          return !o.expectThrow && typeof o.value === 'number' && Math.abs(o.value - c.returnVal) <= 1e-6;
        });
        const allowThresholdIdentityCalib =
          oracle.model === 'threshold_discount' &&
          nonTrivialBaseline.length === 0 &&
          baselineCallsForCalib.length > 0 &&
          baselineCallsForCalib.every((c) => {
            const o = oracle.evalFn(c.argsBefore[0]);
            return !o.expectThrow && typeof o.value === 'number' && Math.abs(o.value - c.returnVal) <= 1e-6;
          });
        const calibrated = matchedNonTrivial.length > 0 || allowThresholdIdentityCalib;
        if (calibrated) {
          rmSync(cfgPath, { force: true });
          const origModUrl = pathToFileURL(origPathByRel.get(numericTargetCall.rel)).href;
          const oracleRunnerPath = join(mutSb, '__studio_oracle_gap_probe.mjs');
          writeFileSync(
            oracleRunnerPath,
            `import * as mod from ${JSON.stringify(origModUrl)};
const fnName = ${JSON.stringify(numericTargetCall.fnName)};
const resolveTargetFn = (m, name) => {
  if (typeof m[name] === 'function') return m[name];
  if (name.includes('.')) {
    const [objK, mK] = name.split('.');
    if (m[objK] && typeof m[objK][mK] === 'function') return m[objK][mK].bind(m[objK]);
    if (m.default && m.default[objK] && typeof m.default[objK][mK] === 'function') return m.default[objK][mK].bind(m.default[objK]);
  }
  if (m.default && typeof m.default[name] === 'function') return m.default[name].bind(m.default);
  if (name === 'default' && typeof m.default === 'function') return m.default;
  return null;
};
const fn = resolveTargetFn(mod, fnName);
if (!fn) { console.log(JSON.stringify({ skipped: true })); process.exit(0); }
const probes = ${JSON.stringify(oracle.probes)};
const out = [];
for (const p of probes) {
  try {
    const val = await fn(p.input);
    out.push({ probeId: p.probeId, input: p.input, expected: p.expected, expectThrow: p.expectThrow, coversReqIds: p.coversReqIds, ruleDesc: p.ruleDesc, threw: false, observed: val });
  } catch (err) {
    out.push({ probeId: p.probeId, input: p.input, expected: p.expected, expectThrow: p.expectThrow, coversReqIds: p.coversReqIds, ruleDesc: p.ruleDesc, threw: true, errorMessage: err instanceof Error ? err.message : String(err), observed: null });
  }
}
console.log(JSON.stringify(out));
`,
            'utf8',
          );
          const permArgs = supportsNodePermissionFlag() ? ['--permission', '--allow-fs-read=*'] : [];
          const pr = spawnSync(process.execPath, [...permArgs, oracleRunnerPath], {
            cwd: mutSb,
            encoding: 'utf8',
            windowsHide: true,
            timeout: 8_000,
          });
          if (pr.status === 0 && pr.stdout) {
            try {
              const parsedOut = JSON.parse(pr.stdout.trim().split(/\r?\n/).pop());
              if (Array.isArray(parsedOut)) {
                const probeResults = parsedOut;
                const evaluatedProbes = probeResults.map((p) => {
                  const ok = p.expectThrow
                    ? Boolean(p.threw)
                    : !p.threw && typeof p.observed === 'number' && Number.isFinite(p.observed) && Math.abs(p.observed - p.expected) <= 1e-6;
                  return { ...p, ok };
                });
                oracleInfo = {
                  synthesized: true,
                  model: oracle.model,
                  summary: oracle.summary,
                  calibrated: true,
                  targetFn: `${numericTargetCall.rel}:${numericTargetCall.fnName}`,
                  probes: evaluatedProbes,
                };
                const failedProbes = evaluatedProbes.filter((p) => !p.ok);
                for (const fp of failedProbes) {
                  const reqIds = fp.coversReqIds.length > 0 ? fp.coversReqIds : gapReqsForOracle.map((x) => x.id);
                  for (const rid of reqIds) {
                    behaviorFailedReqSet.add(rid);
                    const prevEv = requirementEvidence[rid] || { reqId: rid, clause: analyzedById.get(rid)?.clause || '', kind: 'functional_goal' };
                    requirementEvidence[rid] = {
                      ...prevEv,
                      status: 'failed',
                      verificationSource: 'autonomous_gap_probe',
                      passedCases: [],
                      failures: [
                        ...(prevEv.failures || []),
                        {
                          code: 'AUTONOMOUS_GAP_PROBE_MISMATCH',
                          probeId: fp.probeId,
                          ruleDesc: fp.ruleDesc,
                          input: fp.input,
                          expected: fp.expectThrow ? '__THROWS__' : fp.expected,
                          observed: fp.threw ? `__THREW__:${fp.errorMessage}` : fp.observed,
                          detail: `自主缺口补测 (${fp.ruleDesc}) 实测失败: input=${JSON.stringify(fp.input)}, expected=${fp.expectThrow ? 'THROW' : fp.expected}, observed=${fp.threw ? 'THROW' : fp.observed}`,
                        },
                      ],
                    };
                  }
                  behaviorFailures.push({
                    probeId: fp.probeId,
                    coversReqIds: reqIds,
                    ruleDesc: fp.ruleDesc,
                    input: fp.input,
                    expected: fp.expectThrow ? '__THROWS__' : fp.expected,
                    observed: fp.threw ? `__THREW__:${fp.errorMessage}` : fp.observed,
                    detail: `自主缺口补测 (${fp.ruleDesc}) 实测失败: input=${JSON.stringify(fp.input)}, expected=${fp.expectThrow ? 'THROW' : fp.expected}, observed=${fp.threw ? 'THROW' : fp.observed}`,
                  });
                }
                if (failedProbes.length === 0) {
                  for (const gr of gapReqsForOracle) {
                    const matchingProbes = evaluatedProbes.filter((p) => p.ok && p.coversReqIds.includes(gr.id));
                    if (matchingProbes.length > 0) {
                      requirementEvidence[gr.id] = {
                        reqId: gr.id,
                        clause: gr.clause,
                        kind: gr.kind,
                        status: 'verified',
                        verificationSource: 'autonomous_gap_probe',
                        passedCases: [],
                        verifiedScenarios: matchingProbes.map((mp) => ({
                          scenarioId: mp.probeId,
                          source: 'autonomous_gap_probe',
                          testCase: null,
                          callee: `${numericTargetCall.rel}:${numericTargetCall.fnName}`,
                          inputs: [mp.input],
                          expected: mp.expectThrow ? '__THROWS__' : mp.expected,
                          observed: mp.threw ? '__THREW_ERROR__' : mp.observed,
                          ruleDesc: mp.ruleDesc,
                          assertionVerified: true,
                        })),
                      };
                    }
                  }
                }
              }
            } catch {}
          }
        }
      }

      if (!oracleInfo && multiModel?.canSynthesizeOracle && primaryFnKey) {
        const sepIdx = primaryFnKey.lastIndexOf(':');
        const targetRel = primaryFnKey.slice(0, sepIdx);
        const targetFnName = primaryFnKey.slice(sepIdx + 1);
        if (origPathByRel.has(targetRel)) {
          rmSync(cfgPath, { force: true });
          const origModUrl = pathToFileURL(origPathByRel.get(targetRel)).href;
          const mpRunnerPath = join(mutSb, '__studio_multiparam_oracle_probe.mjs');
          writeFileSync(
            mpRunnerPath,
            `import * as mod from ${JSON.stringify(origModUrl)};
const fnName = ${JSON.stringify(targetFnName)};
const resolveTargetFn = (m, name) => {
  if (typeof m[name] === 'function') return m[name];
  if (name.includes('.')) {
    const [objK, mK] = name.split('.');
    if (m[objK] && typeof m[objK][mK] === 'function') return m[objK][mK].bind(m[objK]);
    if (m.default && m.default[objK] && typeof m.default[objK][mK] === 'function') return m.default[objK][mK].bind(m.default[objK]);
  }
  if (m.default && typeof m.default[name] === 'function') return m.default[name].bind(m.default);
  if (name === 'default' && typeof m.default === 'function') return m.default;
  return null;
};
const fn = resolveTargetFn(mod, fnName);
if (!fn) { console.log(JSON.stringify({ skipped: true })); process.exit(0); }
const probes = ${JSON.stringify(multiModel.probes)};
const out = [];
for (const p of probes) {
  try {
    const val = await fn(...p.args);
    out.push({ probeId: p.probeId, args: p.args, expected: p.expected, expectThrow: p.expectThrow, coversReqIds: p.coversReqIds, ruleDesc: p.ruleDesc, threw: false, observed: val });
  } catch (err) {
    out.push({ probeId: p.probeId, args: p.args, expected: p.expected, expectThrow: p.expectThrow, coversReqIds: p.coversReqIds, ruleDesc: p.ruleDesc, threw: true, errorMessage: err instanceof Error ? err.message : String(err), observed: null });
  }
}
console.log(JSON.stringify(out));
`,
            'utf8',
          );
          const permArgs = supportsNodePermissionFlag() ? ['--permission', '--allow-fs-read=*'] : [];
          const pr = spawnSync(process.execPath, [...permArgs, mpRunnerPath], {
            cwd: mutSb,
            encoding: 'utf8',
            windowsHide: true,
            timeout: 8_000,
          });
          if (pr.status === 0 && pr.stdout) {
            try {
              const parsedOut = JSON.parse(pr.stdout.trim().split(/\r?\n/).pop());
              if (Array.isArray(parsedOut)) {
                const evaluatedProbes = parsedOut.map((p) => {
                  const ok = p.expectThrow
                    ? Boolean(p.threw)
                    : !p.threw && observedMatchesExpectedNumeric(p.observed, p.expected);
                  return { ...p, ok };
                });
                oracleInfo = {
                  synthesized: true,
                  model: 'multi_param_decision_table',
                  summary: `multiParam(outputMode=${multiModel.outputMode}, rules=${multiModel.rules.length}, probes=${evaluatedProbes.length})`,
                  calibrated: true,
                  targetFn: primaryFnKey,
                  probes: evaluatedProbes,
                };
                const failedProbes = evaluatedProbes.filter((p) => !p.ok);
                for (const fp of failedProbes) {
                  const reqIds = fp.coversReqIds.length > 0 ? fp.coversReqIds : gapReqsForOracle.map((x) => x.id);
                  for (const rid of reqIds) {
                    behaviorFailedReqSet.add(rid);
                    const prevEv = requirementEvidence[rid] || { reqId: rid, clause: analyzedById.get(rid)?.clause || '', kind: 'functional_goal' };
                    requirementEvidence[rid] = {
                      ...prevEv,
                      status: 'failed',
                      verificationSource: 'autonomous_gap_probe',
                      passedCases: [],
                      failures: [
                        ...(prevEv.failures || []),
                        {
                          code: 'AUTONOMOUS_MULTIPARAM_PROBE_MISMATCH',
                          probeId: fp.probeId,
                          ruleDesc: fp.ruleDesc,
                          input: fp.args,
                          expected: fp.expectThrow ? '__THROWS__' : fp.expected,
                          observed: fp.threw ? `__THREW__:${fp.errorMessage}` : fp.observed,
                          detail: `多参数独立验证 (${fp.ruleDesc}) 实测失败: args=${JSON.stringify(fp.args)}, expected=${fp.expectThrow ? 'THROW' : fp.expected}, observed=${fp.threw ? 'THROW' : fp.observed}`,
                        },
                      ],
                    };
                  }
                  behaviorFailures.push({
                    probeId: fp.probeId,
                    coversReqIds: reqIds,
                    ruleDesc: fp.ruleDesc,
                    input: fp.args,
                    expected: fp.expectThrow ? '__THROWS__' : fp.expected,
                    observed: fp.threw ? `__THREW__:${fp.errorMessage}` : fp.observed,
                    detail: `多参数独立验证 (${fp.ruleDesc}) 实测失败: args=${JSON.stringify(fp.args)}, expected=${fp.expectThrow ? 'THROW' : fp.expected}, observed=${fp.threw ? 'THROW' : fp.observed}`,
                  });
                }
              }
            } catch {}
          }
        }
      }
    }

    for (const req of reqs) {
      const sem = analyzedById.get(req.id);
      if (isSummaryLikeClause(sem)) continue;
      const ev = requirementEvidence[req.id];
      if (!ev || ev.status === 'unverified') {
        failedReqSet.add(req.id);
      } else if (ev.status === 'failed') {
        behaviorFailedReqSet.add(req.id);
      }
      if (ev && '_matchedCallIds' in ev) delete ev._matchedCallIds;
    }

    for (const req of reqs) {
      const sem = analyzedById.get(req.id);
      if (!isSummaryLikeClause(sem)) continue;
      const subReqs = reqs.filter((r) => r.id !== req.id && !isSummaryLikeClause(analyzedById.get(r.id)));
      if (subReqs.length === 0) {
        failedReqSet.add(req.id);
        requirementEvidence[req.id] = {
          reqId: req.id,
          clause: req.clause,
          kind: req.kind,
          status: 'unverified',
          verificationSource: 'unverified',
          passedCases: [],
          verifiedScenarios: [],
          gapReason: '总括条款缺少可验证子规则证据',
        };
        continue;
      }
      const anySubBehaviorFailed = subReqs.some((r) => behaviorFailedReqSet.has(r.id));
      const anySubUnverified = subReqs.some((r) => failedReqSet.has(r.id));
      if (anySubBehaviorFailed) {
        behaviorFailedReqSet.add(req.id);
        requirementEvidence[req.id] = {
          reqId: req.id,
          clause: req.clause,
          kind: req.kind,
          status: 'failed',
          verificationSource: 'aggregate_of_sub_requirements',
          passedCases: [],
          verifiedScenarios: [],
          gapReason: `子规则存在实测行为失败 (${subReqs.filter((r) => behaviorFailedReqSet.has(r.id)).map((r) => r.id).join(', ')})`,
        };
      } else if (anySubUnverified) {
        failedReqSet.add(req.id);
        requirementEvidence[req.id] = {
          reqId: req.id,
          clause: req.clause,
          kind: req.kind,
          status: 'unverified',
          verificationSource: 'aggregate_of_sub_requirements',
          passedCases: [],
          verifiedScenarios: [],
          gapReason: `子规则存在未验证缺口 (${subReqs.filter((r) => failedReqSet.has(r.id)).map((r) => r.id).join(', ')})`,
        };
      } else {
        const aggCases = [...new Set(subReqs.flatMap((r) => requirementEvidence[r.id]?.passedCases || []))];
        const aggScenarios = subReqs.flatMap((r) =>
          (requirementEvidence[r.id]?.verifiedScenarios || []).map((s) => ({ ...s, subReqId: r.id })),
        );
        requirementEvidence[req.id] = {
          reqId: req.id,
          clause: req.clause,
          kind: req.kind,
          status: 'verified',
          verificationSource: 'aggregate_of_sub_requirements',
          passedCases: aggCases,
          verifiedScenarios: aggScenarios,
        };
      }
    }
  } catch (err) {
    return {
      unverifiedReqIds: reqs.map((r) => r.id),
      behaviorFailedReqIds: [],
      behaviorFailures: [],
      requirementEvidence: {},
      oracleInfo: null,
      runtimeTraceSummary: null,
      sandboxError: err instanceof Error ? err.message : String(err),
    };
  } finally {
    if (junctionMounted) {
      safeUnmountSandboxJunction(sbNodeModules);
    }
    if (!existsSync(sbNodeModules)) {
      try { rmSync(mutSb, { recursive: true, force: true }); } catch {}
    }
  }
  return {
    unverifiedReqIds: [...failedReqSet],
    behaviorFailedReqIds: [...behaviorFailedReqSet],
    behaviorFailures,
    requirementEvidence,
    oracleInfo,
    runtimeTraceSummary,
  };
}

function verifyRequirementCounterfactualReintroductionInSandbox({
  root,
  passDoc,
  firstFailDoc,
  candidateBusinessArtifacts,
  executedTestSources,
  reqs,
  allReqs = null,
  contract,
}) {
  const snapshot = firstFailDoc?.sourceSnapshot;
  if (!snapshot || typeof snapshot !== 'object' || Object.keys(snapshot).length === 0) {
    return { verified: false, reason: 'NO_FIRST_FAILURE_SOURCE_SNAPSHOT' };
  }
  const curFrozen = passDoc?.frozenFiles || {};
  const priorFrozenKeySet = Array.isArray(firstFailDoc?.frozenFileKeys) && firstFailDoc.frozenFileKeys.length > 0
    ? new Set(firstFailDoc.frozenFileKeys)
    : new Set(Object.keys(snapshot));
  const executedTestSet = new Set((passDoc?.executedTestFiles || []).map((x) => normalizeEntryRelPath(x)));
  const isTestRel = (rel) => TEST_FILE_RE.test(rel) || executedTestSet.has(normalizeEntryRelPath(rel));
  const addedBusinessRels = Object.keys(curFrozen).filter((rel) => !isTestRel(rel) && !priorFrozenKeySet.has(rel));
  const hasNonTestDiff =
    addedBusinessRels.length > 0 ||
    Object.entries(snapshot).some(([rel, oldContent]) => {
      if (isTestRel(rel)) return false;
      const cur = join(root, rel);
      return !existsSync(cur) || readFileSync(cur, 'utf8') !== oldContent;
    });
  if (!hasNonTestDiff) return { verified: false, reason: 'NO_SOURCE_DIFF_FROM_FIRST_FAILURE' };

  const sb = mkdtempSync(join(tmpdir(), 'studio-req-reintro-'));
  const sbNodeModules = join(sb, 'node_modules');
  let junctionMounted = false;
  try {
    copyProjectToIsolatedSandbox(root, sb);
    const srcNodeModules = join(root, 'node_modules');
    if (existsSync(srcNodeModules) && !existsSync(sbNodeModules)) {
      symlinkSync(srcNodeModules, sbNodeModules, 'junction');
      junctionMounted = true;
    }
    for (const rel of addedBusinessRels) {
      const dstAdded = resolveInside(sb, rel);
      if (dstAdded && existsSync(dstAdded.abs)) rmSync(dstAdded.abs, { force: true });
    }
    for (const [rel, oldContent] of Object.entries(snapshot)) {
      if (isTestRel(rel)) continue;
      const dstInside = resolveInside(sb, rel);
      if (!dstInside) continue;
      mkdirSync(dirname(dstInside.abs), { recursive: true });
      writeFileSync(dstInside.abs, oldContent, 'utf8');
    }
    let remappedCommand = passDoc?.command;
    if (Array.isArray(passDoc?.command) && passDoc.command.length >= 1) {
      const normRootLower = root.replace(/\\/g, '/').toLowerCase();
      const mappedArgs = passDoc.command.slice(1).map((arg) => {
        const s = String(arg);
        const sNorm = s.replace(/\\/g, '/');
        if (sNorm.toLowerCase().startsWith(normRootLower + '/') || sNorm.toLowerCase() === normRootLower) {
          return join(sb, relative(root, s));
        }
        return s;
      });
      remappedCommand = [passDoc.command[0], ...mappedArgs];
      const env = { ...process.env };
      delete env.NODE_TEST_CONTEXT;
      const testRun = spawnCommandCrossPlatform(passDoc.command[0], mappedArgs, { cwd: sb, env, encoding: 'utf8', windowsHide: true, timeout: 15_000 });
      if (testRun.status !== 0 && !testRun.error) {
        return { verified: true, blockedBy: 'test_suite', reintroducedExitCode: testRun.status ?? 1, checkedAt: new Date().toISOString() };
      }
    }
    const reintroHashes = collectProjectSourceHashes(sb);
    const reintroProbe = runSandboxOutputMutationProbe({
      root: sb,
      passDoc: { ...passDoc, command: remappedCommand, frozenFiles: reintroHashes },
      frozenFiles: reintroHashes,
      candidateBusinessArtifacts,
      allArtifactsAreStaticConstants: false,
      executedTestSources,
      reqs,
      allReqs: Array.isArray(allReqs) && allReqs.length > 0 ? allReqs : reqs,
      contract: { ...contract, readOnly: false },
    });
    if (reintroProbe.sandboxError) {
      return { verified: false, reason: `REINTRO_SANDBOX_ERROR:${reintroProbe.sandboxError}` };
    }
    if (
      reintroProbe.behaviorFailedReqIds.length > 0 ||
      (reintroProbe.behaviorFailures || []).length > 0 ||
      (reintroProbe.unverifiedReqIds.length > 0 && Object.keys(reintroProbe.requirementEvidence || {}).length > 0)
    ) {
      return {
        verified: true,
        blockedBy: (reintroProbe.behaviorFailedReqIds.length > 0 || (reintroProbe.behaviorFailures || []).length > 0) ? 'requirement_behavior_gate' : 'requirement_coverage_gate',
        reintroducedFailedReqs: reintroProbe.behaviorFailedReqIds.length > 0 ? reintroProbe.behaviorFailedReqIds : reintroProbe.unverifiedReqIds,
        checkedAt: new Date().toISOString(),
      };
    }
    return { verified: false, reason: 'REINTRODUCED_OLD_REQUIREMENT_DEFECT_UNEXPECTEDLY_PASSED' };
  } finally {
    if (junctionMounted) safeUnmountSandboxJunction(sbNodeModules);
    if (!existsSync(sbNodeModules)) {
      try { rmSync(sb, { recursive: true, force: true }); } catch {}
    }
  }
}

function isNonStubWebArtifact(root, relPath) {
  const full = join(root, relPath);
  if (!existsSync(full)) return false;
  if (!/\.html?$/i.test(relPath)) return true;
  const html = readFileSync(full, 'utf8').trim();
  return /<script\b|<body\b[\s\S]*<[a-z]+/i.test(html) && html.replace(/<\/?(?:html|head|body|title)\b[^>]*>/gi, '').trim().length > 0;
}

function checkPlatformCoveredByEvidence(platform, passDoc, executedTestSources, candidateArtifacts, root, explicitProof) {
  const executableBodies = executedTestSources.map((s) => stripCommentsAndTestTitles(s));
  if (platform === 'desktop-or-cli' || platform === 'cli') {
    return executableBodies.some((b) => /\bassert(?:_eq|_ne|Equal|True|False|Raises)?\b|\bexpect\s*\(|process\.exit/.test(b));
  }
  if (explicitProof && typeof explicitProof === 'object') {
    if (explicitProof.verified === false) return false;
    if (explicitProof.verified === true && explicitProof.evidencePath) {
      return true;
    }
  }
  const bodiesBlob = executableBodies.join('\n');
  const cmdAndOutBlob = `${Array.isArray(passDoc?.command) ? passDoc.command.join(' ') : ''}\n${passDoc?.stdout || ''}`;
  if (platform === 'android') {
    const hasAndroidProjectOrBinary = candidateArtifacts.some((p) =>
      /(?:^|\/)android\/|AndroidManifest\.xml$|build\.gradle|\.(?:apk|aab)$/i.test(p),
    );
    const hasAndroidRuntimeEvidence =
      /\b(?:adb|apksigner|gradlew|gradle|kotlinc|emulator)\b|\.apk\b/i.test(cmdAndOutBlob) ||
      /\b(?:spawnSync|execFileSync)\s*\([^)]*(?:adb|gradlew|gradle|kotlinc|apksigner)/i.test(bodiesBlob);
    return hasAndroidProjectOrBinary && hasAndroidRuntimeEvidence;
  }
  if (platform === 'web') {
    const webArtifacts = candidateArtifacts.filter((p) =>
      /(?:^|\/)(?:web|dist-web|public)\/|\.(?:html|htm|css|tsx|jsx|vue|svelte)$|vite\.config|webpack\.config/i.test(p),
    );
    const hasNonStubWeb = webArtifacts.some((p) => isNonStubWebArtifact(root, p));
    const hasWebRuntimeEvidence =
      /\b(?:playwright|puppeteer|JSDOM|happy-dom|webdriver|chromium)\b/i.test(`${cmdAndOutBlob}\n${bodiesBlob}`) ||
      (/\b(?:document|window|navigator)\.[A-Za-z_$]/.test(bodiesBlob) && webArtifacts.length > 0);
    return hasNonStubWeb && hasWebRuntimeEvidence;
  }
  if (platform === 'windows-desktop') {
    const runnerKind = passDoc?.testSummary?.runnerKind || '';
    const hasNativeRealPass =
      ['cargo', 'flutter', 'pytest', 'unittest'].includes(runnerKind) &&
      Number(passDoc?.testSummary?.realPassedCount || 0) >= 1 &&
      !passDoc?.testSummary?.isSyntaxOnly;
    const hasWinArtifact = candidateArtifacts.some((p) =>
      /(?:^|\/)src-tauri\/|\.(?:rs|exe|msi|dart|py)$|tauri\.conf\.json$|Cargo\.toml$|pubspec\.yaml$/i.test(p),
    );
    const hasWinRuntimeEvidence =
      hasNativeRealPass ||
      /\b(?:cargo\s+test|tauri\s+build)\b|\.exe\b/i.test(cmdAndOutBlob) ||
      /\b(?:spawnSync|execFileSync)\s*\([^)]*(?:\.exe|cargo|tauri)/i.test(bodiesBlob);
    return hasWinArtifact && hasWinRuntimeEvidence;
  }
  if (platform === 'ios') {
    const hasIosArtifact = candidateArtifacts.some((p) =>
      /(?:^|\/)ios\/|\.(?:swift|m|mm|ipa|xcodeproj)$|Podfile$/i.test(p),
    );
    const hasIosRuntimeEvidence = /\b(?:xcodebuild|simctl)\b|\.ipa\b/i.test(`${cmdAndOutBlob}\n${bodiesBlob}`);
    return hasIosArtifact && hasIosRuntimeEvidence;
  }
  return executableBodies.length > 0;
}

function isPureReadOnlyLocalTestInvocation(root, verifyCmd, verifyArgs) {
  const cmdBase = basename(String(verifyCmd || '')).toLowerCase();
  if (cmdBase !== 'node' && cmdBase !== 'node.exe') return false;
  if (!Array.isArray(verifyArgs) || verifyArgs.length === 0) return false;
  const hasTestFlag = verifyArgs.some((a) => a === '--test' || String(a).startsWith('--test='));
  if (!hasTestFlag) return false;
  if (verifyArgs.some((a) => ['-e', '--eval', '-p', '--print', '-r', '--require', '--import'].includes(String(a)))) {
    return false;
  }
  const testRels = extractReferencedTestRelPaths(root, verifyArgs);
  if (testRels.length === 0) return false;
  for (const rel of testRels) {
    if (!STRICT_TEST_ENTRY_RE.test(rel)) return false;
    const abs = join(root, rel);
    if (!existsSync(abs)) return false;
    const src = readFileSync(abs, 'utf8');
    if (/\b(?:writeFile\w*|appendFile\w*|rmSync|unlink\w*|rename\w*|cpSync|copyFile\w*|spawn\w*|exec\w*|fetch)\b/.test(src)) {
      return false;
    }
  }
  return true;
}

export function loadAndVerifyRequirementBindingManifest({
  root,
  auditDir,
  taskId,
  contract,
  passDoc,
  allExecutedFiles = [],
  allPassedCases = [],
  explicitPath = '',
}) {
  const rootAbs = resolve(root);
  const rawExplicit = String(explicitPath || '').trim();
  const manifestPath = rawExplicit
    ? isAbsolute(rawExplicit)
      ? resolve(rawExplicit)
      : resolve(rootAbs, rawExplicit)
    : join(auditDir, `requirement-bindings-${taskId}.json`);

  if (!existsSync(manifestPath)) {
    if (rawExplicit) {
      return {
        present: true,
        ok: false,
        code: 'DELIVERY_BINDING_MANIFEST_INVALID',
        manifestPath,
        verifiedByReqId: new Map(),
        boundPlatforms: new Set(),
        errors: [`显式指定的绑定清单文件不存在: ${rawExplicit}`],
        reason: `显式指定的工程绑定清单不存在: ${rawExplicit}`,
      };
    }
    return {
      present: false,
      ok: true,
      manifestPath: null,
      verifiedByReqId: new Map(),
      boundPlatforms: new Set(),
      errors: [],
    };
  }

  let doc;
  try {
    doc = JSON.parse(readFileSync(manifestPath, 'utf8'));
  } catch (err) {
    return {
      present: true,
      ok: false,
      code: 'DELIVERY_BINDING_MANIFEST_INVALID',
      manifestPath,
      verifiedByReqId: new Map(),
      boundPlatforms: new Set(),
      errors: [`JSON 解析失败: ${err instanceof Error ? err.message : String(err)}`],
      reason: '工程绑定清单 JSON 解析失败',
    };
  }

  const errors = [];
  if (!isPlainObject(doc)) errors.push('清单根节点必须是 JSON 对象');
  if (doc?.schema !== 1) errors.push(`schema 必须为 1，实际为 ${JSON.stringify(doc?.schema)}`);
  if (doc?.taskId !== contract?.taskId) {
    errors.push(`taskId 不匹配: 清单为 ${doc?.taskId}，合同为 ${contract?.taskId}`);
  }
  const expectedRev = Number(contract?.revision || 1);
  if (Number(doc?.contractRevision) !== expectedRev) {
    errors.push(`contractRevision 不匹配: 清单为 ${doc?.contractRevision}，合同为 ${expectedRev}`);
  }
  if (!Array.isArray(doc?.bindings)) errors.push('bindings 必须为数组');

  if (errors.length > 0) {
    return {
      present: true,
      ok: false,
      code: 'DELIVERY_BINDING_MANIFEST_INVALID',
      manifestPath,
      verifiedByReqId: new Map(),
      boundPlatforms: new Set(),
      errors,
      reason: `工程绑定清单头校验失败: ${errors.join('；')}`,
    };
  }

  const frozenFiles = passDoc?.frozenFiles || {};
  const frozenKeys = new Set(Object.keys(frozenFiles));
  const verifiedByReqId = new Map();
  const boundPlatforms = new Set();

  for (let i = 0; i < doc.bindings.length; i++) {
    const b = doc.bindings[i];
    if (!isPlainObject(b) || typeof b.reqId !== 'string' || !b.reqId.trim()) {
      errors.push(`bindings[${i}] 缺少有效 reqId`);
      continue;
    }
    const reqId = b.reqId.trim();
    const itemErrors = [];

    const businessFiles = Array.isArray(b.businessFiles)
      ? b.businessFiles.map((f) => String(f || '').replace(/\\/g, '/').replace(/^\.\//, '')).filter(Boolean)
      : [];
    for (const bf of businessFiles) {
      if (!frozenKeys.has(bf) || !existsSync(join(rootAbs, bf))) {
        itemErrors.push(`businessFile 未锁定在 frozenFiles 或不存在: ${bf}`);
      }
    }

    let validEvidenceKinds = 0;

    const testCases = Array.isArray(b.testCases) ? b.testCases.map((c) => String(c || '').trim()).filter(Boolean) : [];
    const testFiles = Array.isArray(b.testFiles)
      ? b.testFiles.map((f) => String(f || '').replace(/\\/g, '/').replace(/^\.\//, '')).filter(Boolean)
      : [];
    if (testCases.length > 0 || testFiles.length > 0) {
      if (testCases.length === 0) {
        itemErrors.push('提供了 testFiles 但缺少 testCases');
      } else if (testFiles.length === 0) {
        itemErrors.push('提供了 testCases 但缺少至少 1 个 testFiles');
      } else {
        const missedCases = testCases.filter((c) => !allPassedCases.includes(c) && !hasMatchedCaseIdentity(c, allPassedCases));
        const badFiles = testFiles.filter((f) => !frozenKeys.has(f) || !existsSync(join(rootAbs, f)));
        if (missedCases.length > 0) itemErrors.push(`testCases 未在真实通过记录中命中: ${missedCases.join(', ')}`);
        if (badFiles.length > 0) itemErrors.push(`testFiles 未锁定在 frozenFiles 或不存在: ${badFiles.join(', ')}`);
        if (missedCases.length === 0 && badFiles.length === 0) validEvidenceKinds++;
      }
    }

    const runtimeReceipts = Array.isArray(b.runtimeReceipts)
      ? b.runtimeReceipts.map((p) => String(p || '').trim()).filter(Boolean)
      : [];
    if (runtimeReceipts.length > 0) {
      let receiptAllOk = true;
      for (const rp of runtimeReceipts) {
        const abs = isAbsolute(rp) ? resolve(rp) : resolve(rootAbs, rp);
        if (!existsSync(abs)) {
          itemErrors.push(`runtimeReceipt 文件不存在: ${rp}`);
          receiptAllOk = false;
          continue;
        }
        try {
          const rDoc = JSON.parse(readFileSync(abs, 'utf8'));
          const receiptMode = /^runtime-verify-full-accept(?:-[a-z0-9_-]+)?\.json$/i.test(basename(abs))
            ? 'full-accept'
            : 'binding';
          const coreCheck = validateRuntimeReceiptCore(rDoc, {
            root: rootAbs,
            auditDir,
            passDoc,
            currentHashes: frozenFiles,
            mode: receiptMode,
          });
          if (!coreCheck.ok) {
            itemErrors.push(`runtimeReceipt 校验失败 (${coreCheck.reason}): ${rp}`);
            receiptAllOk = false;
          }
        } catch {
          itemErrors.push(`runtimeReceipt JSON 解析失败: ${rp}`);
          receiptAllOk = false;
        }
      }
      if (receiptAllOk) validEvidenceKinds++;
    }

    const qaReports = Array.isArray(b.qaReports) ? b.qaReports.map((p) => String(p || '').trim()).filter(Boolean) : [];
    if (qaReports.length > 0) {
      const resolvedQa = qaReports.map((p) => (isAbsolute(p) ? resolve(p) : resolve(rootAbs, p)));
      const missingQa = resolvedQa.filter((p) => !existsSync(p));
      if (missingQa.length > 0) {
        itemErrors.push(`qaReport 文件不存在: ${missingQa.join(', ')}`);
      } else {
        const qaRes = auditQaReport({ reportPaths: resolvedQa, projectDir: rootAbs });
        if (!qaRes.ok) {
          itemErrors.push(`qaReport 未通过反假绿审计 (${qaRes.violations.map((v) => v.code).join(', ')})`);
        } else {
          validEvidenceKinds++;
        }
      }
    }

    if (validEvidenceKinds === 0 && itemErrors.length === 0) {
      itemErrors.push('缺少真实可执行证据（禁止仅凭 note 放行）');
    }

    if (itemErrors.length > 0) {
      errors.push(`${reqId}: ${itemErrors.join('；')}`);
      continue;
    }

    verifiedByReqId.set(reqId, {
      reqId,
      verificationSource: 'engineering_binding_manifest',
      manifestPath,
      testCases,
      testFiles,
      runtimeReceipts,
      qaReports,
      businessFiles,
      executedTests: testFiles.length > 0 ? testFiles : allExecutedFiles,
      ...(typeof b.note === 'string' && b.note.trim() ? { note: scrubText(b.note.trim()) } : {}),
    });
    if (Array.isArray(b.platforms)) {
      for (const p of b.platforms) {
        if (typeof p === 'string' && p.trim()) boundPlatforms.add(p.trim());
      }
    }
  }

  return {
    present: true,
    ok: errors.length === 0,
    code: errors.length === 0 ? 'OK' : 'DELIVERY_BINDING_MANIFEST_INVALID',
    manifestPath,
    verifiedByReqId,
    boundPlatforms,
    errors,
    ...(errors.length > 0 ? { reason: `工程绑定清单条款校验失败: ${errors.join(' | ')}` } : {}),
  };
}

export function evaluateTaskDelivery({
  projectDir,
  taskId,
  requirementProofs = {},
  platformProofs = {},
  artifactBindings = {},
  unverifiedItems = [],
  pendingDecisions = [],
  cleanReplayVerified = false,
  allowAutoEntrypointProbe = true,
  humanRelayCount = 0,
  midTaskTechQuestions = 0,
  qaReports = [],
  auditQaReports = true,
  qaAuditOptions = {},
  bindingManifestPath = '',
  requireFullAcceptRobot = undefined,
}) {
  if (!projectDir || !taskId) throw new Error('DELIVERY_ARGS_REQUIRED');
  const root = resolve(projectDir);
  const contractInfo = findExistingContract(root, taskId);
  if (!contractInfo) {
    return {
      ok: false,
      code: 'DELIVERY_MISSING_CONTRACT',
      reason: `任务 (${taskId}) 缺少正式验收单 contract-${taskId}.json，禁止将单项调试结果直接作为整单合格交付`,
    };
  }

  const { contract, auditDir } = contractInfo;
  const currentHashes = collectProjectSourceHashes(root);
  const measuredMetrics = readTaskInteractionMetrics(auditDir, taskId, { humanRelayCount, midTaskTechQuestions });
  const cleanUnverifiedItems = (Array.isArray(unverifiedItems) ? unverifiedItems : [])
    .map((x) => String(x || '').trim())
    .filter(Boolean);

  if (cleanUnverifiedItems.length > 0) {
    return {
      ok: false,
      code: 'DELIVERY_UNVERIFIED_GAPS_REMAINING',
      unverifiedItems: cleanUnverifiedItems,
      metrics: measuredMetrics,
      reason: `存在尚未验证的必验缺口，严禁签发整单合格: ${cleanUnverifiedItems.join('；')}`,
    };
  }

  const latestStatusPath = join(auditDir, `verify-latest-${taskId}.json`);
  if (existsSync(latestStatusPath)) {
    try {
      const latestStatus = JSON.parse(readFileSync(latestStatusPath, 'utf8'));
      if (latestStatus && latestStatus.ok !== true) {
        return {
          ok: false,
          code: 'DELIVERY_INVALIDATED_BY_LATEST_FAILURE',
          latestFailureCode: latestStatus.code || 'VERIFY_FAILED',
          metrics: measuredMetrics,
          reason: `同任务最新一次验证失败 (${latestStatus.code || 'VERIFY_FAILED'})，先前任何合格记录均已废止`,
        };
      }
    } catch {}
  }

  if (contract.readOnly) {
    const roDiff = diffHashMaps(contract.sourceSnapshotBefore, currentHashes);
    if (roDiff.drifted.length > 0) {
      return {
        ok: false,
        code: 'DELIVERY_READ_ONLY_SOURCE_MUTATED',
        drifted: roDiff.drifted,
        reason: '只读排查任务检测到原项目文件发生变化，判定不合格',
      };
    }
    const unexecPath = join(auditDir, `verify-unexecuted-${taskId}.json`);
    const passPath = join(auditDir, `verify-pass-${taskId}.json`);
    if (existsSync(unexecPath) && !existsSync(passPath)) {
      return {
        ok: false,
        code: 'READ_ONLY_VERIFICATION_UNEXECUTED_GAP',
        verificationStatus: 'UNEXECUTED',
        originalPreserved: true,
        reportPath: unexecPath,
        reason: '只读环境无法保证被测脚本不触碰原件，已完成静态诊断并保全原件，按规范如实报告未执行缺口，不发合格通知',
      };
    }
    if (!existsSync(passPath)) {
      return {
        ok: false,
        code: 'DELIVERY_MISSING_VERIFY_PASS',
        reason: '缺少只读验证通过记录',
      };
    }
    const passDoc = JSON.parse(readFileSync(passPath, 'utf8'));
    if (passDoc.ok !== true || passDoc.invalidatedByLaterFailure) {
      return {
        ok: false,
        code: 'DELIVERY_INVALIDATED_BY_LATEST_FAILURE',
        reason: '只读验证记录已被后续失败废止',
      };
    }
    if (passDoc.deliveryBlockedCode) {
      return {
        ok: false,
        code: passDoc.deliveryBlockedCode,
        unverifiedItems: passDoc.deliveryBlockedUnverifiedItems || cleanUnverifiedItems,
        reason: passDoc.deliveryBlockedReason || `该只读任务最近一次自动周期因 ${passDoc.deliveryBlockedCode} 被拦截，禁止签发合格`,
      };
    }
    const roQaGate = runDeliveryQaReportGate({ root, auditDir, taskId, qaReports, auditQaReports, qaAuditOptions });
    if (roQaGate.blocked) return roQaGate.failure;
    const brief = buildBossDeliveryReport({
      outcomeSummary: `只读排查完成（${contract.plainRequest}），原项目文件 100% 零改动`,
      passedTestsCount: passDoc.testSummary?.realPassedCount || 1,
      manifestSha256: passDoc.manifestSha256,
      cleanReplayVerified,
      evidencePath: passPath,
      unverifiedItems: cleanUnverifiedItems,
      pendingDecisions,
    });
    return {
      ok: true,
      code: 'DELIVERY_QUALIFIED_READ_ONLY',
      taskId,
      contractRevision: contract.revision || 1,
      originalPreserved: true,
      bossBriefLines: brief,
      metrics: measuredMetrics,
      ...(roQaGate.summary ? { qaAudit: roQaGate.summary } : {}),
    };
  }

  const passPath = join(auditDir, `verify-pass-${taskId}.json`);
  if (!existsSync(passPath)) {
    return {
      ok: false,
      code: 'DELIVERY_MISSING_VERIFY_PASS',
      reason: `缺少正式冻结验证通过记录 (.audit/verify-pass-${taskId}.json)`,
    };
  }
  const passDoc = JSON.parse(readFileSync(passPath, 'utf8'));
  if (passDoc.invalidatedByLaterFailure || passDoc.ok !== true) {
    return {
      ok: false,
      code: 'DELIVERY_INVALIDATED_BY_LATEST_FAILURE',
      latestFailureCode: passDoc.invalidatedCode || 'VERIFY_FAILED',
      reason: '该任务最新一次验证未通过，旧合格结论已废止',
    };
  }
  if (passDoc.deliveryBlockedCode) {
    return {
      ok: false,
      code: passDoc.deliveryBlockedCode,
      unverifiedItems: passDoc.deliveryBlockedUnverifiedItems || cleanUnverifiedItems,
      reason: passDoc.deliveryBlockedReason || `该任务最近一次自动周期因 ${passDoc.deliveryBlockedCode} 被拦截，禁止签发合格`,
    };
  }
  const passSha = sha256File(passPath);
  if (
    passDoc.deliveryQualified === false ||
    passDoc.validForCurrentContract === false ||
    passDoc.supersededByContractRevision ||
    (Array.isArray(contract.supersededVerifyPassHashes) && passSha && contract.supersededVerifyPassHashes.includes(passSha)) ||
    Number(passDoc.contractRevision || 1) !== Number(contract.revision || 1)
  ) {
    return {
      ok: false,
      code: 'DELIVERY_STALE_VERIFY_PASS_SUPERSEDED_BY_AMENDMENT',
      expectedRevision: contract.revision || 1,
      actualRevision: passDoc.contractRevision || 1,
      reason: '需求补充或修订后尚未重新运行验证，旧验证结论已失效',
    };
  }

  const mandatoryScan = collectMandatoryRegressionEntries(root, auditDir, currentHashes);
  if (!mandatoryScan.ok) {
    return {
      ok: false,
      code: 'MANDATORY_REGRESSION_MANIFEST_OR_FILE_MISSING',
      manifestIssues: mandatoryScan.issues,
      reason: '回归清单损坏或声明的必跑回归测试文件缺失，禁止整单合格',
    };
  }
  const verifiedRegMap = new Map(
    (Array.isArray(passDoc.mandatoryRegressionsVerified) ? passDoc.mandatoryRegressionsVerified : []).map((x) => [x.relPath, x]),
  );
  const executedSet = new Set([
    ...(Array.isArray(passDoc.executedTestFiles) ? passDoc.executedTestFiles : []),
    ...verifiedRegMap.keys(),
  ]);
  for (const regEntry of mandatoryScan.entries) {
    if (!executedSet.has(regEntry.relPath)) {
      return {
        ok: false,
        code: 'DELIVERY_MANDATORY_REGRESSION_NOT_EXECUTED',
        missingRegression: regEntry.relPath,
        reason: `必跑回归文件 (${regEntry.relPath}) 未在本轮冻结验证中执行`,
      };
    }
    if (Array.isArray(regEntry.requiredCases) && regEntry.requiredCases.length > 0) {
      const regCases = new Set([
        ...(Array.isArray(passDoc.testSummary?.passedCases) ? passDoc.testSummary.passedCases : []),
        ...(Array.isArray(verifiedRegMap.get(regEntry.relPath)?.passedCases) ? verifiedRegMap.get(regEntry.relPath).passedCases : []),
      ]);
      const missedCase = regEntry.requiredCases.find((c) => !hasMatchedCaseIdentity(c, regCases));
      if (missedCase) {
        return {
          ok: false,
          code: 'DELIVERY_MANDATORY_REGRESSION_CASE_MISSING',
          missingRegression: regEntry.relPath,
          missingCase: missedCase,
          reason: `必跑回归用例 (${regEntry.relPath} :: ${missedCase}) 未在本轮真实通过`,
        };
      }
    }
  }

  const frozenCheck = verifyFrozenCandidateUnchanged(root);
  if (!frozenCheck.ok) {
    return {
      ok: false,
      code: 'DELIVERY_EVIDENCE_INVALIDATED_BY_SOURCE_DRIFT',
      drifted: frozenCheck.drifted,
      reason: '最后一次验收后存在源码/输入文件改动，既有验收证据已失效',
    };
  }
  const passDrift = diffHashMaps(passDoc.frozenFiles, currentHashes);
  if (passDrift.drifted.length > 0) {
    return {
      ok: false,
      code: 'DELIVERY_EVIDENCE_INVALIDATED_BY_SOURCE_DRIFT',
      drifted: passDrift.drifted,
      reason: '当前磁盘文件与 verify-pass 冻结清单不一致',
    };
  }

  const ts = passDoc.testSummary || {};
  const effectiveUnexpectedSkipCount =
    typeof ts.unexpectedSkipCount === 'number' ? ts.unexpectedSkipCount : Number(ts.skipCount || 0);
  if (
    ts.isSyntaxOnly ||
    ts.isReadOnlyTextInspection ||
    effectiveUnexpectedSkipCount > 0 ||
    ts.todoCount > 0 ||
    (ts.isTestRunner && ts.realPassedCount <= 0)
  ) {
    return {
      ok: false,
      code: 'DELIVERY_TEST_SUMMARY_NOT_STRICT_PASS',
      testSummary: ts,
      reason: '验证记录存在未授权 SKIP/TODO、仅查语法/阅读文本或真实通过数为 0，拒绝整单交付',
    };
  }

  const verifiedArtifacts = {};
  for (const [artName, artInfo] of Object.entries(artifactBindings || {})) {
    const p = typeof artInfo === 'string' ? artInfo : artInfo?.path;
    const expectedSha = typeof artInfo === 'object' ? artInfo?.expectedSha256 : '';
    const bundleManifestPath = typeof artInfo === 'object' ? artInfo?.manifestPath : '';
    const full = isAbsolute(String(p || '')) ? p : join(root, String(p || ''));
    if (!p || !existsSync(full)) {
      return { ok: false, code: 'DELIVERY_ARTIFACT_MISSING', artifact: artName };
    }
    const st = statSync(full);
    if (st.isDirectory()) {
      if (bundleManifestPath) {
        const mFull = isAbsolute(bundleManifestPath) ? bundleManifestPath : join(root, bundleManifestPath);
        const bCheck = verifyDeliveryBundleIntegrity({
          bundleDir: full,
          manifestPath: mFull,
          requirePureLf: Boolean(artInfo?.requirePureLf),
          minFileCount: Number(artInfo?.minFileCount) || 1,
        });
        if (!bCheck.ok) {
          return { ok: false, code: 'DELIVERY_BUNDLE_INTEGRITY_FAILED', artifact: artName, bundleCheck: bCheck };
        }
        verifiedArtifacts[artName] = { path: String(p), treeSha256: bCheck.actualTreeSha256, fileCount: bCheck.actualFileCount };
      } else {
        const dirFiles = collectProjectSourceHashes(full);
        const count = Object.keys(dirFiles).length;
        if (count === 0) {
          return { ok: false, code: 'DELIVERY_EMPTY_ARTIFACT_DIRECTORY', artifact: artName, reason: `交付目录 ${p} 为空，禁止空包交付` };
        }
        verifiedArtifacts[artName] = { path: String(p), treeSha256: sha256Text(JSON.stringify(dirFiles)), fileCount: count };
      }
      continue;
    }
    const actualArtSha = sha256File(full);
    if (expectedSha && actualArtSha !== String(expectedSha).toLowerCase()) {
      return { ok: false, code: 'DELIVERY_ARTIFACT_HASH_MISMATCH', artifact: artName };
    }
    verifiedArtifacts[artName] = { path: String(p), sha256: actualArtSha };
  }

  const allExecutedFiles = [
    ...new Set([
      ...(Array.isArray(passDoc.executedTestFiles) ? passDoc.executedTestFiles : []),
      ...(Array.isArray(passDoc.mandatoryRegressionsVerified) ? passDoc.mandatoryRegressionsVerified.map((x) => x.relPath) : []),
    ]),
  ];
  const executedFileSet = new Set(allExecutedFiles);
  const isNodeTestScriptFile = (rel) => {
    if (TEST_FILE_RE.test(rel) || executedFileSet.has(rel)) return true;
    const full = join(root, rel);
    if (!existsSync(full) || !SOURCE_CODE_EXT_RE.test(full)) return false;
    try {
      const head = readFileSync(full, 'utf8').slice(0, 1024);
      return /['"]node:test['"]/.test(head);
    } catch {
      return false;
    }
  };

  const candidateBusinessArtifacts = Object.keys(passDoc.frozenFiles || {}).filter(
    (rel) => !isNodeTestScriptFile(rel) && !rel.endsWith('regression-manifest.json') && !/\.md$/i.test(rel),
  );
  for (const rel of candidateBusinessArtifacts) {
    if (!verifiedArtifacts[rel]) {
      verifiedArtifacts[rel] = { path: rel, sha256: passDoc.frozenFiles[rel] };
    }
  }
  if (Object.keys(verifiedArtifacts).length === 0) {
    return {
      ok: false,
      code: 'DELIVERY_EMPTY_ARTIFACTS',
      reason: '候选中不存在任何绑定的实际业务制品文件，禁止空制品集交付',
    };
  }

  const allContractReqs = Array.isArray(contract.requirements) ? contract.requirements : [];
  const deferredReqs = allContractReqs.filter((r) => r && r.status === 'DEFERRED');
  const reqs = allContractReqs.filter((r) => r && r.status !== 'DEFERRED');
  if (allContractReqs.length > 0 && reqs.length === 0) {
    return {
      ok: false,
      code: 'DELIVERY_ALL_REQUIREMENTS_DEFERRED_REJECTED',
      deferredRequirements: deferredReqs.map((r) => ({
        id: r.id,
        clause: r.clause,
        reason: r.deferredReason || '',
        phase: r.deferredPhase || 'phase-2',
      })),
      reason: '合同中全部需求均标记为 DEFERRED 延后，当前无任何有效交付需求，拒绝签发合格',
    };
  }
  const allPassedCases = [
    ...new Set([
      ...(Array.isArray(ts.passedCases) ? ts.passedCases : []),
      ...(Array.isArray(passDoc.mandatoryRegressionsVerified)
        ? passDoc.mandatoryRegressionsVerified.flatMap((x) => (Array.isArray(x.passedCases) ? x.passedCases : []))
        : []),
    ]),
  ];
  const bindingManifest = loadAndVerifyRequirementBindingManifest({
    root,
    auditDir,
    taskId,
    contract,
    passDoc,
    allExecutedFiles,
    allPassedCases,
    explicitPath: bindingManifestPath,
  });
  if (bindingManifest.present && !bindingManifest.ok) {
    return {
      ok: false,
      code: 'DELIVERY_BINDING_MANIFEST_INVALID',
      manifestPath: bindingManifest.manifestPath,
      errors: bindingManifest.errors,
      reason: bindingManifest.reason,
    };
  }

  const {
    robotReadiness,
    appPlatforms,
    required: effectiveRequireFullAcceptRobot,
  } = resolveProjectRobotRequirement(root, requireFullAcceptRobot);
  if (effectiveRequireFullAcceptRobot && robotReadiness.validEntries.length === 0) {
    return {
      ok: false,
      code: 'DELIVERY_MISSING_FULL_ACCEPT_ROBOT',
      taskId,
      robotReadiness,
      appPlatforms,
      reason:
        robotReadiness.invalidEntries.length > 0
          ? `项目已登记的全功能检测机器人无效 (${robotReadiness.invalidEntries.map((x) => `${x.command}:${x.reason}`).join('; ')})，禁止签发交付合格`
          : '应用型项目未在 .agents/studio-project.json 中登记有效的全功能检测机器人 (commands.robot / commands.fullAccept)，禁止签发交付合格',
    };
  }
  const executedTestSources = allExecutedFiles
    .map((rel) => {
      const full = join(root, rel);
      return existsSync(full) ? readFileSync(full, 'utf8') : '';
    })
    .filter(Boolean);
  const candidateArtifactSources = Object.values(verifiedArtifacts)
    .map((item) => {
      const full = isAbsolute(item.path) ? item.path : join(root, item.path);
      return existsSync(full) && SOURCE_CODE_EXT_RE.test(full) ? readFileSync(full, 'utf8') : '';
    })
    .filter(Boolean);

  const mandatoryPassedCount = Array.isArray(passDoc.mandatoryRegressionsVerified)
    ? passDoc.mandatoryRegressionsVerified.reduce((acc, x) => acc + (Number(x.passedCount) || 0), 0)
    : 0;
  const totalRealPassed = Math.max(Number(ts.realPassedCount) || 0, mandatoryPassedCount, allPassedCases.length);

  if (totalRealPassed <= 0) {
    return {
      ok: false,
      code: 'DELIVERY_NO_EXECUTABLE_VERIFICATION_EVIDENCE',
      reason: '本轮没有任何真实通过的测试用例或实测入口执行证据，拒绝交付',
    };
  }

  const declaredEntrypoints = Array.isArray(contract.declaredEntrypoints) && contract.declaredEntrypoints.length
    ? contract.declaredEntrypoints
    : extractDeclaredEntrypoints(contract.plainRequest || '', root);
  const baseDeclaredOutputs = Array.isArray(contract.declaredOutputTargets) && contract.declaredOutputTargets.length
    ? contract.declaredOutputTargets
    : extractDeclaredOutputTargets(contract.plainRequest || '');
  const inlineOutputsFromEntries = declaredEntrypoints.flatMap((e) => (Array.isArray(e.inlineOutputTargets) ? e.inlineOutputTargets : []));
  const declaredOutputTargets = [...new Set([...baseDeclaredOutputs, ...inlineOutputsFromEntries])];
  const effectiveContract = { ...contract, declaredEntrypoints, declaredOutputTargets };

  let entrypointCheck = { ok: true, code: 'NO_DECLARED_ENTRYPOINTS', results: [], evidencePath: null };
  if (declaredEntrypoints.length > 0) {
    entrypointCheck = verifyDeclaredEntrypoints({
      root,
      auditDir,
      taskId,
      contract: effectiveContract,
      passDoc,
      executedTestSources,
      reqs,
      allowAutoEntrypointProbe,
    });
    if (!entrypointCheck.ok) {
      return {
        ok: false,
        code: entrypointCheck.code,
        entrypointEvidencePath: entrypointCheck.evidencePath || null,
        entrypointResults: entrypointCheck.results || [],
        failedEntrypoints: entrypointCheck.failedEntries || [],
        unverifiedEntrypoints: entrypointCheck.unverifiedEntries || [],
        unverifiedRequirements: [...new Set((entrypointCheck.failedEntries || []).flatMap((x) => x.failedReqIds || []))],
        metrics: measuredMetrics,
        reason: entrypointCheck.reason,
      };
    }
  }

  const allImpactedPlatforms = Array.isArray(contract.impactedPlatforms) && contract.impactedPlatforms.length
    ? contract.impactedPlatforms
    : ['desktop-or-cli'];
  const deferredPlatforms = [];
  const impactedPlatforms = [];
  for (const plat of allImpactedPlatforms) {
    const mentionedInDeferred = deferredReqs.some(
      (r) => Array.isArray(r.impactedPlatforms) && r.impactedPlatforms.includes(plat),
    );
    const mentionedInActive = reqs.some(
      (r) => !Array.isArray(r.impactedPlatforms) || r.impactedPlatforms.length === 0 || r.impactedPlatforms.includes(plat),
    );
    if (mentionedInDeferred && !mentionedInActive) {
      deferredPlatforms.push(plat);
    } else {
      impactedPlatforms.push(plat);
    }
  }
  const fullAcceptRobotCheck = effectiveRequireFullAcceptRobot
    ? evaluateFullAcceptRobotReceipts({
        root,
        auditDir,
        passDoc,
        currentHashes,
        impactedPlatforms,
        validRobotEntries: robotReadiness.validEntries,
        qaAuditOptions,
      })
    : null;

  const unverifiedPlatforms = [];
  const platformBindings = {};
  for (const plat of impactedPlatforms) {
    const explicitPlatProof = platformProofs?.[plat];
    let explicitPathOk = true;
    if (explicitPlatProof?.evidencePath) {
      const fullEv = isAbsolute(explicitPlatProof.evidencePath)
        ? explicitPlatProof.evidencePath
        : join(root, explicitPlatProof.evidencePath);
      explicitPathOk = isValidExplicitEvidenceFile(fullEv, taskId, passDoc.manifestSha256, contract.revision || 1);
    }
    const robotCoversPlat = Boolean(fullAcceptRobotCheck?.ok && fullAcceptRobotCheck.coversPlatform(plat));
    const covered =
      explicitPathOk &&
      (bindingManifest.boundPlatforms.has(plat) ||
        robotCoversPlat ||
        (declaredEntrypoints.length > 0 && (plat === 'cli' || plat === 'desktop-or-cli')
          ? entrypointCheck.ok
          : checkPlatformCoveredByEvidence(
              plat,
              passDoc,
              executedTestSources,
              Object.keys(verifiedArtifacts),
              root,
              explicitPlatProof,
            )));
    if (!covered) {
      unverifiedPlatforms.push(plat);
    } else {
      platformBindings[plat] = {
        verified: true,
        candidateManifestSha256: passDoc.manifestSha256,
        executedTests: allExecutedFiles,
        ...(bindingManifest.boundPlatforms.has(plat)
          ? { verificationSource: 'engineering_binding_manifest' }
          : robotCoversPlat
            ? { verificationSource: 'full_accept_robot_receipt' }
            : {}),
        ...(declaredEntrypoints.length > 0 && (plat === 'cli' || plat === 'desktop-or-cli')
          ? { verifiedEntrypoints: entrypointCheck.results.map((r) => r.rawSpec) }
          : {}),
      };
    }
  }
  const unverifiedReqs = [];
  const requirementBindings = {};
  const entrypointsSatisfiedAllReqs = declaredEntrypoints.length > 0 && entrypointCheck.ok;
  const allArtifactsAreStaticConstants =
    candidateArtifactSources.length > 0 &&
    candidateArtifactSources.every((src) => isPureStaticConstantSource(src));
  for (const req of reqs) {
    const manifestBound = bindingManifest.verifiedByReqId.get(req.id);
    if (manifestBound) {
      requirementBindings[req.id] = {
        clause: req.clause,
        kind: req.kind,
        verificationSource: 'engineering_binding_manifest',
        manifestPath: manifestBound.manifestPath,
        executedTests: manifestBound.executedTests,
        passedCases: manifestBound.testCases,
        runtimeReceipts: manifestBound.runtimeReceipts,
        qaReports: manifestBound.qaReports,
        artifacts: manifestBound.businessFiles.length > 0 ? manifestBound.businessFiles : Object.keys(verifiedArtifacts),
        ...(manifestBound.note ? { note: manifestBound.note } : {}),
      };
      continue;
    }
    const explicitProof = requirementProofs?.[req.id];
    if (explicitProof) {
      if (explicitProof.verified === false) {
        unverifiedReqs.push(req.id);
        continue;
      }
      const caseOk = !explicitProof.testCase || allPassedCases.includes(explicitProof.testCase);
      const evOk =
        !explicitProof.evidencePath ||
        isValidExplicitEvidenceFile(
          isAbsolute(explicitProof.evidencePath) ? explicitProof.evidencePath : join(root, explicitProof.evidencePath),
          taskId,
          passDoc.manifestSha256,
          contract.revision || 1,
        );
      if (explicitProof.verified === true && caseOk && evOk && (explicitProof.testCase || explicitProof.evidencePath)) {
        requirementBindings[req.id] = {
          clause: req.clause,
          verifiedBy: explicitProof.testCase || explicitProof.evidencePath,
          artifacts: Object.keys(verifiedArtifacts),
        };
        continue;
      }
    }
    const autoCovered =
      checkClauseCoveredByExecutedEvidence(
        req,
        allPassedCases,
        executedTestSources,
        candidateArtifactSources,
        root,
        reqs,
        effectiveContract,
      ) || entrypointsSatisfiedAllReqs;
    if (!autoCovered) {
      unverifiedReqs.push(req.id);
    } else {
      requirementBindings[req.id] = {
        clause: req.clause,
        kind: req.kind,
        verificationSource: entrypointsSatisfiedAllReqs ? 'declared_entrypoint_probe' : 'executed_test_assertions',
        executedTests: allExecutedFiles,
        passedCases: entrypointsSatisfiedAllReqs ? [] : (allArtifactsAreStaticConstants ? allPassedCases : []),
        artifacts: Object.keys(verifiedArtifacts),
        ...(entrypointsSatisfiedAllReqs
          ? {
              verifiedEntrypoints: entrypointCheck.results.map((r) => ({
                entryId: r.entryId,
                rawSpec: r.rawSpec,
                verificationSource: r.verificationSource,
              })),
            }
          : {}),
      };
    }
  }

  const isNativeNonNodeRunner =
    ['cargo', 'flutter', 'pytest', 'unittest'].includes(ts.runnerKind) &&
    Number(ts.realPassedCount || 0) >= 1 &&
    effectiveUnexpectedSkipCount === 0 &&
    Number(ts.todoCount || 0) === 0 &&
    Number(ts.failCount || 0) === 0 &&
    !ts.isSyntaxOnly &&
    !ts.isReadOnlyTextInspection &&
    allPassedCases.length >= 1;

  const autoReqsToMutate = reqs.filter((r) => {
    if (bindingManifest.verifiedByReqId.has(r.id)) return false;
    if (requirementProofs?.[r.id]) return false;
    if (entrypointsSatisfiedAllReqs && isClauseDeterministicallyAutoProbable(r, effectiveContract)) {
      return false;
    }
    if (isNativeNonNodeRunner) return true;
    const sem = analyzeRequirementClauseSemantics(r, reqs, effectiveContract);
    if (unverifiedReqs.includes(r.id) && sem.isCleaningOrthogonal) return false;
    return true;
  });

  let requirementEvidencePath = null;
  let counterfactualRequirementReintroduction = null;
  let behaviorFailures = [];
  let requirementGapDetails = {};

const NATIVE_SYMBOL_STOPWORDS = new Set([
  'the', 'and', 'for', 'with', 'from', 'that', 'this', 'must', 'should', 'return', 'returns', 'input', 'output',
  'true', 'false', 'null', 'none', 'void', 'test', 'tests', 'case', 'cases', 'check', 'verify', 'pass', 'fail',
  'error', 'assert', 'expect', 'equal', 'equals', 'value', 'result', 'item', 'items', 'data', 'file', 'path',
  'pubspec', 'json', 'yaml', 'toml', 'http', 'https', 'utf8', 'windows', 'android', 'linux', 'macos', 'cli',
  'shift', 'ctrl', 'alt', 'usb', 'bug', 'bugs', 'api', 'ui', 'ux', 'ime', 'tsf', 'jni', 'apk', 'exe', 'dll',
  'cpu', 'gpu', 'ram', 'fps', 'log', 'logs', 'key', 'keys', 'tab', 'esc', 'enter', 'space', 'app', 'ios',
  'web', 'mac', 'win', 'pdf', 'html', 'css', 'sql', 'mode', 'sync', 'list', 'set', 'get', 'ok', 'err', 'fix',
  'add', 'new', 'old',
]);

function stripNativeComments(src, ext) {
  const s = String(src || '');
  if (ext === '.py') {
    return s.replace(/^[ \t]*#.*$/gm, '');
  }
  return s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(?<!:)\/\/.*$/gm, '');
}

function splitTopLevelArgs(argStr) {
  const out = [];
  let cur = '';
  let depth = 0;
  let quote = '';
  for (let i = 0; i < argStr.length; i++) {
    const ch = argStr[i];
    if (quote) {
      cur += ch;
      if (ch === '\\' && i + 1 < argStr.length) {
        cur += argStr[++i];
      } else if (ch === quote) {
        quote = '';
      }
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      cur += ch;
    } else if (ch === '(' || ch === '[' || ch === '{') {
      depth++;
      cur += ch;
    } else if (ch === ')' || ch === ']' || ch === '}') {
      depth = Math.max(0, depth - 1);
      cur += ch;
    } else if (ch === ',' && depth === 0) {
      out.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

function extractBalancedParenCalls(text, headRe) {
  const calls = [];
  const re = new RegExp(headRe.source, headRe.flags.includes('g') ? headRe.flags : headRe.flags + 'g');
  for (const m of text.matchAll(re)) {
    const openIdx = m.index + m[0].length - 1;
    let depth = 0;
    let quote = '';
    let closeIdx = -1;
    for (let i = openIdx; i < text.length; i++) {
      const ch = text[i];
      if (quote) {
        if (ch === '\\') { i++; continue; }
        if (ch === quote) quote = '';
        continue;
      }
      if (ch === '"' || ch === "'" || ch === '`') { quote = ch; continue; }
      if (ch === '(') depth++;
      else if (ch === ')') {
        depth--;
        if (depth === 0) { closeIdx = i; break; }
      }
    }
    if (closeIdx > openIdx) {
      calls.push({
        kind: m[1] || m[0],
        inner: text.slice(openIdx + 1, closeIdx),
        raw: text.slice(m.index, closeIdx + 1),
      });
    }
  }
  return calls;
}

function extractNumbersFromExpr(expr) {
  const nums = [];
  for (const m of String(expr || '').matchAll(/(?<![A-Za-z0-9_.])-?\d+(?:\.\d+)?(?![A-Za-z0-9_])/g)) {
    const n = Number(m[0]);
    if (Number.isFinite(n)) nums.push(n);
  }
  return nums;
}

function extractStringsFromExpr(expr) {
  const strs = [];
  for (const m of String(expr || '').matchAll(/(['"`])((?:\\.|(?!\1)[^\\\r\n])*)\1/g)) {
    strs.push(m[2]);
  }
  return strs;
}

function extractIdentifiersFromExpr(expr) {
  const ids = [];
  for (const m of String(expr || '').matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
    const id = m[1];
    if (!NATIVE_SYMBOL_STOPWORDS.has(id.toLowerCase())) ids.push(id);
  }
  return [...new Set(ids)];
}

function parseCallExpression(expr, localBindings = new Map()) {
  const s = String(expr || '').trim();
  const unwrapped = s.replace(/^(?:equals|is|same)\s*\(([\s\S]*)\)$/, '$1').trim();
  const directCall = /^(?:[A-Za-z_][A-Za-z0-9_]*(?:::\s*|\.))?([A-Za-z_][A-Za-z0-9_]*)\s*\(([\s\S]*)\)$/.exec(unwrapped);
  if (directCall && !/^(?:equals|is|same|Some|Ok|Err|int|float|str|String|Vec)$/i.test(directCall[1])) {
    return {
      callee: directCall[1],
      argsRaw: directCall[2].trim(),
      argsNumbers: extractNumbersFromExpr(directCall[2]),
      argsStrings: extractStringsFromExpr(directCall[2]),
    };
  }
  if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(unwrapped) && localBindings.has(unwrapped)) {
    return parseCallExpression(localBindings.get(unwrapped), new Map());
  }
  return null;
}

function buildAssertionFact(testFile, testCase, runnerKind, lhs, rhs, localBindings, isNegativeGuard, rawAssertion) {
  const lhsCall = parseCallExpression(lhs, localBindings);
  const rhsCall = !lhsCall ? parseCallExpression(rhs, localBindings) : null;
  const callInfo = lhsCall || rhsCall;
  const expectedSide = rhsCall && !lhsCall ? lhs : rhs;
  const actualSide = rhsCall && !lhsCall ? rhs : lhs;
  const expectedUnwrapped = String(expectedSide || '').trim().replace(/^(?:equals|is|same)\s*\(([\s\S]*)\)$/, '$1').trim();
  const allIds = [...new Set([
    ...(callInfo?.callee ? [callInfo.callee] : []),
    ...extractIdentifiersFromExpr(lhs),
    ...extractIdentifiersFromExpr(rhs),
  ])];
  return {
    testFile,
    testCase,
    runnerKind,
    callee: callInfo?.callee || null,
    exprIdentifiers: allIds,
    argsRaw: callInfo?.argsRaw ?? String(actualSide || '').trim(),
    argsNumbers: callInfo ? callInfo.argsNumbers : extractNumbersFromExpr(actualSide),
    argsStrings: callInfo ? callInfo.argsStrings : extractStringsFromExpr(actualSide),
    expectedRaw: expectedUnwrapped,
    expectedNumbers: extractNumbersFromExpr(expectedUnwrapped),
    expectedStrings: extractStringsFromExpr(expectedUnwrapped),
    isNegativeGuard: Boolean(isNegativeGuard),
    rawAssertion: String(rawAssertion || '').trim().slice(0, 220),
  };
}

function extractExecutedTestBodies(relFile, src, allPassedCases, runnerKind) {
  const bodies = [];
  const lower = relFile.toLowerCase();
  if (runnerKind === 'pytest' || runnerKind === 'unittest' || lower.endsWith('.py')) {
    const clean = stripNativeComments(src, '.py');
    const lines = clean.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const m = /^([ \t]*)(?:async\s+)?def\s+(test_[A-Za-z0-9_]+)\s*\([^)]*\)\s*:/.exec(lines[i]);
      if (!m) continue;
      const indent = m[1].length;
      const fnName = m[2];
      const matched = allPassedCases.find((c) => hasMatchedCaseIdentity(fnName, [c]) || hasMatchedCaseIdentity(c, [fnName]));
      let j = i + 1;
      const block = [];
      while (j < lines.length) {
        const l = lines[j];
        if (!l.trim()) { block.push(l); j++; continue; }
        const curIndent = /^([ \t]*)/.exec(l)[1].length;
        if (curIndent <= indent) break;
        block.push(l);
        j++;
      }
      if (matched) bodies.push({ testFile: relFile, testCase: matched, fnName, body: block.join('\n') });
      i = j - 1;
    }
    return bodies;
  }
  if (runnerKind === 'cargo' || lower.endsWith('.rs')) {
    const clean = stripNativeComments(src, '.rs');
    const fnRe = /((?:#\[[^\]]*\]\s*)*#\[\s*(?:(?:tokio::)?test|rstest|test_case)\b[^\]]*\](?:\s*#\[[^\]]*\])*)\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)[^{]*\{/g;
    for (const m of clean.matchAll(fnRe)) {
      const attrs = m[1] || '';
      const fnName = m[2];
      const shouldPanic = /#\[\s*should_panic\b/.test(attrs);
      const matched = allPassedCases.find((c) => hasMatchedCaseIdentity(fnName, [c]) || c.endsWith(`::${fnName}`));
      const braceStart = m.index + m[0].length - 1;
      let depth = 0;
      let quote = '';
      let endIdx = -1;
      for (let i = braceStart; i < clean.length; i++) {
        const ch = clean[i];
        if (quote) {
          if (ch === '\\') { i++; continue; }
          if (ch === quote) quote = '';
          continue;
        }
        if (ch === '"') { quote = '"'; continue; }
        if (ch === '{') depth++;
        else if (ch === '}') {
          depth--;
          if (depth === 0) { endIdx = i; break; }
        }
      }
      if (matched && endIdx > braceStart) {
        bodies.push({ testFile: relFile, testCase: matched, fnName, shouldPanic, body: clean.slice(braceStart + 1, endIdx) });
      }
    }
    return bodies;
  }
  if (runnerKind === 'flutter' || lower.endsWith('.dart')) {
    const clean = stripNativeComments(src, '.dart');
    const tRe = /\b(?:test|testWidgets)\s*\(\s*(['"`])((?:\\.|(?!\1)[^\\\r\n])+)\1\s*,/g;
    for (const m of clean.matchAll(tRe)) {
      const title = m[2].trim();
      const matched = allPassedCases.find((c) => hasMatchedCaseIdentity(title, [c]) || c.includes(title));
      const openParen = clean.indexOf('(', m.index);
      let depth = 0;
      let quote = '';
      let endIdx = -1;
      for (let i = openParen; i < clean.length; i++) {
        const ch = clean[i];
        if (quote) {
          if (ch === '\\') { i++; continue; }
          if (ch === quote) quote = '';
          continue;
        }
        if (ch === '"' || ch === "'" || ch === '`') { quote = ch; continue; }
        if (ch === '(') depth++;
        else if (ch === ')') {
          depth--;
          if (depth === 0) { endIdx = i; break; }
        }
      }
      if (matched && endIdx > openParen) {
        bodies.push({ testFile: relFile, testCase: matched, fnName: title, body: clean.slice(openParen, endIdx + 1) });
      }
    }
  }
  return bodies;
}

function extractNativeExecutedAssertions(root, executedFiles, allPassedCases, runnerKind) {
  const assertions = [];
  for (const rel of executedFiles || []) {
    const full = join(root, rel);
    if (!existsSync(full)) continue;
    let src = '';
    try { src = readFileSync(full, 'utf8'); } catch { continue; }
    const bodies = extractExecutedTestBodies(rel, src, allPassedCases, runnerKind);
    for (const { testFile, testCase, body, shouldPanic } of bodies) {
      const localBindings = new Map();
      if (runnerKind === 'pytest' || runnerKind === 'unittest') {
        for (const bm of body.matchAll(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^\r\n]+)$/gm)) {
          localBindings.set(bm[1], bm[2].trim());
        }
        for (const call of extractBalancedParenCalls(body, /\bself\.(assertEqual|assertAlmostEqual|assertNotEqual|assertTrue|assertFalse|assertRaises)\s*\(/g)) {
          const parts = splitTopLevelArgs(call.inner);
          if (call.kind === 'assertEqual' || call.kind === 'assertAlmostEqual') {
            if (parts.length >= 2) assertions.push(buildAssertionFact(testFile, testCase, runnerKind, parts[0], parts[1], localBindings, false, call.raw));
          } else if (call.kind === 'assertNotEqual' || call.kind === 'assertRaises') {
            assertions.push(buildAssertionFact(testFile, testCase, runnerKind, parts[0] || '', parts[1] || '', localBindings, true, call.raw));
          } else if ((call.kind === 'assertTrue' || call.kind === 'assertFalse') && parts.length >= 1) {
            const eqM = /^([\s\S]+?)\s*(==|!=)\s*([\s\S]+)$/.exec(parts[0]);
            if (eqM) assertions.push(buildAssertionFact(testFile, testCase, runnerKind, eqM[1], eqM[3], localBindings, eqM[2] === '!=' || call.kind === 'assertFalse', call.raw));
            else assertions.push(buildAssertionFact(testFile, testCase, runnerKind, parts[0], call.kind === 'assertTrue' ? 'True' : 'False', localBindings, call.kind === 'assertFalse', call.raw));
          }
        }
        for (const am of body.matchAll(/^\s*assert\s+([^\r\n]+)$/gm)) {
          const expr = am[1].split(/,(?=\s*['"])/)[0].trim();
          const eqM = /^([\s\S]+?)\s*(==|!=)\s*([\s\S]+)$/.exec(expr);
          if (eqM) assertions.push(buildAssertionFact(testFile, testCase, runnerKind, eqM[1], eqM[3], localBindings, eqM[2] === '!=', am[0]));
          else assertions.push(buildAssertionFact(testFile, testCase, runnerKind, expr, 'True', localBindings, false, am[0]));
        }
        if (/\bpytest\.raises\s*\(/.test(body)) {
          assertions.push(buildAssertionFact(testFile, testCase, runnerKind, body, 'raises', localBindings, true, 'pytest.raises(...)'));
        }
      } else if (runnerKind === 'cargo') {
        for (const bm of body.matchAll(/\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)(?:\s*:[^=]+)?\s*=\s*([^;]+);/g)) {
          localBindings.set(bm[1], bm[2].trim());
        }
        if (shouldPanic) {
          assertions.push(buildAssertionFact(testFile, testCase, runnerKind, body, 'should_panic', localBindings, true, '#[should_panic]'));
        }
        for (const call of extractBalancedParenCalls(body, /\b((?:debug_)?assert(?:_eq|_ne)?)!\s*\(/g)) {
          const parts = splitTopLevelArgs(call.inner);
          const kind = call.kind.replace(/^debug_/, '');
          if (kind === 'assert_eq' && parts.length >= 2) {
            assertions.push(buildAssertionFact(testFile, testCase, runnerKind, parts[0], parts[1], localBindings, false, call.raw));
          } else if (kind === 'assert_ne' && parts.length >= 2) {
            assertions.push(buildAssertionFact(testFile, testCase, runnerKind, parts[0], parts[1], localBindings, true, call.raw));
          } else if (kind === 'assert' && parts.length >= 1) {
            const matchesM = /^matches!\s*\(([\s\S]+)\)$/.exec(parts[0].trim());
            if (matchesM) {
              const mParts = splitTopLevelArgs(matchesM[1]);
              if (mParts.length >= 2) {
                assertions.push(buildAssertionFact(testFile, testCase, runnerKind, mParts[0], mParts.slice(1).join(', '), localBindings, false, call.raw));
                continue;
              }
            }
            const eqM = /^([\s\S]+?)\s*(==|!=)\s*([\s\S]+)$/.exec(parts[0]);
            if (eqM) assertions.push(buildAssertionFact(testFile, testCase, runnerKind, eqM[1], eqM[3], localBindings, eqM[2] === '!=', call.raw));
            else assertions.push(buildAssertionFact(testFile, testCase, runnerKind, parts[0], 'true', localBindings, false, call.raw));
          }
        }
        for (const call of extractBalancedParenCalls(body, /\b(assert_[a-z0-9_]+)\s*\(/gi)) {
          if (/^assert_(?:eq|ne)$/i.test(call.kind)) continue;
          const parts = splitTopLevelArgs(call.inner);
          if (parts.length >= 2) {
            assertions.push(buildAssertionFact(testFile, testCase, runnerKind, parts[0], parts[1], localBindings, false, call.raw));
          } else if (parts.length === 1) {
            assertions.push(buildAssertionFact(testFile, testCase, runnerKind, parts[0], call.kind, localBindings, false, call.raw));
          }
        }
      } else if (runnerKind === 'flutter') {
        for (const bm of body.matchAll(/\b(?:final|var|const|[A-Za-z_][A-Za-z0-9_<>?]*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+);/g)) {
          localBindings.set(bm[1], bm[2].trim());
        }
        for (const call of extractBalancedParenCalls(body, /\b(expect)\s*\(/g)) {
          const parts = splitTopLevelArgs(call.inner);
          if (parts.length >= 2) {
            const isNeg = /\b(?:throws|isNot|isFalse)\b/i.test(parts[1]);
            assertions.push(buildAssertionFact(testFile, testCase, runnerKind, parts[0], parts[1], localBindings, isNeg, call.raw));
          }
        }
      }
    }
  }
  return assertions;
}

function extractCodeSymbolsFromClause(text, businessSymbols = []) {
  const s = String(text || '');
  const out = [];
  const hasCjk = /[\u4e00-\u9fa5]/.test(s);
  const bizSet = new Set((businessSymbols || []).map((b) => String(b || '').toLowerCase()));
  const explicitCodeTokens = new Set();
  for (const bm of s.matchAll(/`([A-Za-z_][A-Za-z0-9_]*)`/g)) {
    explicitCodeTokens.add(bm[1]);
  }
  for (const cm of s.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*\(/g)) {
    explicitCodeTokens.add(cm[1]);
  }
  for (const m of s.matchAll(/\b([A-Za-z_][A-Za-z0-9_]{2,})\b/g)) {
    const id = m[1];
    const lower = id.toLowerCase();
    if (NATIVE_SYMBOL_STOPWORDS.has(lower)) continue;
    const isExplicit = explicitCodeTokens.has(id);
    const inBusiness = bizSet.has(lower);
    if (/^[A-Z0-9]{2,}$/.test(id) && !isExplicit && !inBusiness) continue;
    if (hasCjk && /^[A-Z][a-z]+$/.test(id) && !isExplicit && !inBusiness) continue;
    if (isExplicit || inBusiness || /_/.test(id) || /[a-z][A-Z]/.test(id) || /^[a-z][a-z0-9]{2,}$/.test(id)) {
      out.push(id);
    }
  }
  return [...new Set(out)];
}

function extractExplicitIOPairsFromClause(clause) {
  const s = String(clause || '').trim();
  const pairs = [];
  const seen = new Set();
  const addPair = (inRaw, outRaw, kind) => {
    const key = `${kind}:${inRaw}->${outRaw}`;
    if (seen.has(key)) return;
    seen.add(key);
    pairs.push({ kind, input: inRaw, expected: outRaw });
  };

  const numPatterns = [
    /(?:输入|传入|参数|金额|价格|原价|值为?|给(?:定)?|input|given)\s*(?:为|是|=)?\s*(-?\d+(?:\.\d+)?)[^，,。；;\n]{0,16}?(?:必须|应该|应当|应|要|需|需要|must|should)?\s*(?:返回|输出|等于|得到|结果为|结果是|结果为|为|是|return(?:s)?|output(?:s)?|equal(?:s)?|yield(?:s)?|=|->|=>|→)\s*(-?\d+(?:\.\d+)?)/gi,
    /(-?\d+(?:\.\d+)?)\s*(?:->|=>|→)\s*(-?\d+(?:\.\d+)?)/g,
  ];
  for (const re of numPatterns) {
    for (const m of s.matchAll(re)) {
      const inp = Number(m[1]);
      const exp = Number(m[2]);
      if (Number.isFinite(inp) && Number.isFinite(exp)) addPair(inp, exp, 'number');
    }
  }

  const strPattern = /(?:输入|传入|input|given)\s*(['"`])((?:\\.|(?!\1)[^\\\r\n])+)\1[^，,。；;\n]{0,16}?(?:必须|应该|应|要|must|should)?\s*(?:返回|输出|等于|得到|为|return(?:s)?|output(?:s)?|equal(?:s)?|->|=>|→)\s*(['"`])((?:\\.|(?!\3)[^\\\r\n])+)\3/gi;
  for (const m of s.matchAll(strPattern)) {
    addPair(m[2], m[4], 'string');
  }
  return pairs;
}

function assertionMatchesTargetSymbols(assertion, targetSymbols) {
  if (!targetSymbols || targetSymbols.length === 0) return true;
  const targetsLower = new Set(targetSymbols.map((s) => s.toLowerCase()));
  if (assertion.callee && targetsLower.has(assertion.callee.toLowerCase())) return true;
  return (assertion.exprIdentifiers || []).some((id) => targetsLower.has(id.toLowerCase()));
}

function assertionMatchesIOPair(assertion, pair) {
  if (pair.kind === 'number') {
    const inOk = (assertion.argsNumbers || []).some((n) => Math.abs(n - pair.input) <= 1e-6);
    const outOk = (assertion.expectedNumbers || []).some((n) => Math.abs(n - pair.expected) <= 1e-6);
    return inOk && outOk;
  }
  if (pair.kind === 'string') {
    const inOk = (assertion.argsStrings || []).includes(pair.input);
    const outOk = (assertion.expectedStrings || []).includes(pair.expected);
    return inOk && outOk;
  }
  return false;
}

function assertionMatchesExpectedOutcome(assertion, expectedOutcome) {
  if (!expectedOutcome) return false;
  const inNums = assertion.argsNumbers || [];
  const expNums = assertion.expectedNumbers || [];
  if (expNums.length === 0) return false;
  if (expectedOutcome.kind === 'zero') {
    return expNums.some((e) => Math.abs(e) <= 1e-9);
  }
  if (inNums.length === 0) return false;
  if (expectedOutcome.kind === 'multiply_ratio' && Number.isFinite(expectedOutcome.ratio)) {
    return inNums.some((x) =>
      Math.abs(x) > 1e-9 &&
      expNums.some((y) => Math.abs(x * expectedOutcome.ratio - y) <= Math.max(1e-6, Math.abs(x * expectedOutcome.ratio) * 0.01)),
    );
  }
  if (expectedOutcome.kind === 'add_fixed' && Number.isFinite(expectedOutcome.delta)) {
    return inNums.some((x) => expNums.some((y) => Math.abs(x + expectedOutcome.delta - y) <= 1e-6));
  }
  if (expectedOutcome.kind === 'sub_fixed' && Number.isFinite(expectedOutcome.delta)) {
    return inNums.some((x) => expNums.some((y) => Math.abs(x - expectedOutcome.delta - y) <= 1e-6));
  }
  if (expectedOutcome.kind === 'identity') {
    return inNums.some((x) => expNums.some((y) => Math.abs(x - y) <= 1e-6));
  }
  return false;
}

function collectBusinessDefinedSymbols(root, candidateBusinessArtifacts) {
  const syms = new Set();
  for (const rel of candidateBusinessArtifacts || []) {
    if (!SOURCE_CODE_EXT_RE.test(rel)) continue;
    const full = join(root, rel);
    if (!existsSync(full)) continue;
    let src = '';
    try { src = readFileSync(full, 'utf8'); } catch { continue; }
    for (const m of src.matchAll(/\b(?:def|pub\s+fn|fn|const|final|var|class|struct)\s+([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
      if (!NATIVE_SYMBOL_STOPWORDS.has(m[1].toLowerCase())) syms.add(m[1]);
    }
  }
  return [...syms];
}

function evaluateNativeRequirementsPerClause({
  root,
  reqs,
  allReqs,
  contract,
  executedFiles,
  allPassedCases,
  runnerKind,
  candidateBusinessArtifacts,
  nativeHasCounterfactual,
}) {
  const assertions = extractNativeExecutedAssertions(root, executedFiles, allPassedCases, runnerKind);
  const businessSymbols = collectBusinessDefinedSymbols(root, candidateBusinessArtifacts);
  const contractSymbols = [
    ...new Set([
      ...extractCodeSymbolsFromClause(contract?.plainRequest || '', businessSymbols),
      ...(allReqs || []).flatMap((r) => extractCodeSymbolsFromClause(r.clause || '', businessSymbols)),
    ]),
  ];

  const reqPlans = reqs.map((req) => {
    const sem = analyzeRequirementClauseSemantics(req, allReqs, contract);
    const clauseSymbols = extractCodeSymbolsFromClause(req.clause || '', businessSymbols);
    const explicitIOPairs = extractExplicitIOPairsFromClause(req.clause || '');
    const targetSymbols = clauseSymbols.length > 0 ? clauseSymbols : contractSymbols;
    const isAggregateWithChildren =
      explicitIOPairs.length === 0 &&
      reqs.some((other) => other.id !== req.id && extractExplicitIOPairsFromClause(other.clause || '').length > 0);
    return { req, sem, clauseSymbols, targetSymbols, explicitIOPairs, isAggregateWithChildren };
  });

  const resultsById = new Map();
  const evalSinglePlan = (plan, requireAllExplicitChildren) => {
    const { req, sem, targetSymbols, explicitIOPairs } = plan;
    const effectiveTargets = targetSymbols.length > 0 ? targetSymbols : businessSymbols;
    const relevant = assertions.filter((a) => assertionMatchesTargetSymbols(a, effectiveTargets));

    if (assertions.length === 0) {
      return {
        status: 'unverified',
        boundCases: [],
        boundAssertions: [],
        gapReason: `原生 ${runnerKind} 已通过用例中未提取到可核验的断言语句（禁止仅凭用例名或退出码放行）`,
      };
    }
    if (relevant.length === 0) {
      return {
        status: 'unverified',
        boundCases: [],
        boundAssertions: [],
        gapReason: `已通过的 ${runnerKind} 断言未调用或覆盖需求目标符号 (${effectiveTargets.join(', ') || '业务模块'})`,
      };
    }

    if (explicitIOPairs.length > 0) {
      const matchedAssertions = [];
      const missingPairs = [];
      for (const pair of explicitIOPairs) {
        const hit = relevant.find((a) => !a.isNegativeGuard && assertionMatchesIOPair(a, pair));
        if (hit) matchedAssertions.push(hit);
        else missingPairs.push(`${pair.input}->${pair.expected}`);
      }
      if (missingPairs.length > 0) {
        return {
          status: 'unverified',
          boundCases: [],
          boundAssertions: [],
          gapReason: `缺少需求指定的实际输入/预期断言证据: ${missingPairs.join(', ')}`,
        };
      }
      return {
        status: 'verified',
        verificationSource: nativeHasCounterfactual
          ? `native_${runnerKind}_io_bound_with_counterfactual`
          : `native_${runnerKind}_io_bound_assertion`,
        boundCases: [...new Set(matchedAssertions.map((a) => a.testCase))],
        boundAssertions: matchedAssertions.map((a) => ({
          testCase: a.testCase,
          callee: a.callee,
          argsRaw: a.argsRaw,
          expectedRaw: a.expectedRaw,
        })),
      };
    }

    const expectedOutcome = sem?.structuredRule?.expectedOutcome || null;
    if (expectedOutcome) {
      const formulaHits = relevant.filter((a) => !a.isNegativeGuard && assertionMatchesExpectedOutcome(a, expectedOutcome));
      if (formulaHits.length === 0) {
        return {
          status: 'unverified',
          boundCases: [],
          boundAssertions: [],
          gapReason: `已通过的 ${runnerKind} 断言未验证需求规则期望 (${expectedOutcome.kind})`,
        };
      }
      if (requireAllExplicitChildren) {
        const childPlans = reqPlans.filter((p) => p.req.id !== req.id && p.explicitIOPairs.length > 0);
        const unverifiedChildren = childPlans
          .filter((p) => resultsById.get(p.req.id)?.status !== 'verified')
          .map((p) => p.req.id);
        if (unverifiedChildren.length > 0) {
          return {
            status: 'unverified',
            boundCases: [],
            boundAssertions: [],
            gapReason: `关联子需求尚未全部验证通过 (${unverifiedChildren.join(', ')})`,
          };
        }
      }
      return {
        status: 'verified',
        verificationSource: nativeHasCounterfactual
          ? `native_${runnerKind}_rule_bound_with_counterfactual`
          : `native_${runnerKind}_rule_bound_assertion`,
        boundCases: [...new Set(formulaHits.map((a) => a.testCase))],
        boundAssertions: formulaHits.map((a) => ({
          testCase: a.testCase,
          callee: a.callee,
          argsRaw: a.argsRaw,
          expectedRaw: a.expectedRaw,
        })),
      };
    }

    const numericAnchors = sem?.numericAnchors || [];
    if (numericAnchors.length > 0) {
      const anchorHits = relevant.filter((a) => {
        if (a.isNegativeGuard) return false;
        const inNums = a.argsNumbers || [];
        const expNums = a.expectedNumbers || [];
        return numericAnchors.some((anc) =>
          inNums.some((x) => Math.abs(x - anc) <= 1e-6) ||
          expNums.some((y) => Math.abs(y - anc) <= 1e-6) ||
          inNums.some((x) => expNums.some((y) => Math.abs(Math.abs(y - x) - anc) <= 1e-6)),
        );
      });
      if (anchorHits.length === 0) {
        return {
          status: 'unverified',
          boundCases: [],
          boundAssertions: [],
          gapReason: `已通过的 ${runnerKind} 断言未覆盖需求中的数值约束 (${numericAnchors.join(', ')})`,
        };
      }
      return {
        status: 'verified',
        verificationSource: nativeHasCounterfactual
          ? `native_${runnerKind}_anchor_bound_with_counterfactual`
          : `native_${runnerKind}_anchor_bound_assertion`,
        boundCases: [...new Set(anchorHits.map((a) => a.testCase))],
        boundAssertions: anchorHits.map((a) => ({
          testCase: a.testCase,
          callee: a.callee,
          argsRaw: a.argsRaw,
          expectedRaw: a.expectedRaw,
        })),
      };
    }

    const concreteHits = relevant.filter(
      (a) => (a.expectedNumbers.length > 0 || a.expectedStrings.length > 0 || a.isNegativeGuard) && Boolean(a.expectedRaw),
    );
    if (concreteHits.length === 0) {
      return {
        status: 'unverified',
        boundCases: [],
        boundAssertions: [],
        gapReason: `已通过的 ${runnerKind} 断言缺少具体期望结果比对，不能签发需求通过`,
      };
    }
    if (requireAllExplicitChildren) {
      const childPlans = reqPlans.filter((p) => p.req.id !== req.id && p.explicitIOPairs.length > 0);
      const unverifiedChildren = childPlans
        .filter((p) => resultsById.get(p.req.id)?.status !== 'verified')
        .map((p) => p.req.id);
      if (unverifiedChildren.length > 0) {
        return {
          status: 'unverified',
          boundCases: [],
          boundAssertions: [],
          gapReason: `关联子需求尚未全部验证通过 (${unverifiedChildren.join(', ')})`,
        };
      }
    }
    return {
      status: 'verified',
      verificationSource: nativeHasCounterfactual
        ? `native_${runnerKind}_symbol_bound_with_counterfactual`
        : `native_${runnerKind}_symbol_bound_assertion`,
      boundCases: [...new Set(concreteHits.map((a) => a.testCase))],
      boundAssertions: concreteHits.map((a) => ({
        testCase: a.testCase,
        callee: a.callee,
        argsRaw: a.argsRaw,
        expectedRaw: a.expectedRaw,
      })),
    };
  };

  for (const plan of reqPlans) {
    if (!plan.isAggregateWithChildren) {
      resultsById.set(plan.req.id, evalSinglePlan(plan, false));
    }
  }
  for (const plan of reqPlans) {
    if (plan.isAggregateWithChildren) {
      resultsById.set(plan.req.id, evalSinglePlan(plan, true));
    }
  }
  return { assertions, resultsById };
}

  if (unverifiedPlatforms.length === 0 && autoReqsToMutate.length > 0 && isNativeNonNodeRunner) {
    const nativeLessonPath = join(auditDir, 'lessons-regression-index.json');
    let nativeHasCounterfactual = false;
    if (existsSync(nativeLessonPath)) {
      try {
        const list = JSON.parse(readFileSync(nativeLessonPath, 'utf8'));
        nativeHasCounterfactual =
          Array.isArray(list) &&
          list.some((it) => it && it.taskId === taskId && it.counterfactualReintroduction?.verified === true);
      } catch {}
    }
    const { assertions: nativeAssertions, resultsById } = evaluateNativeRequirementsPerClause({
      root,
      reqs: autoReqsToMutate,
      allReqs: reqs,
      contract: effectiveContract,
      executedFiles: allExecutedFiles,
      allPassedCases,
      runnerKind: ts.runnerKind,
      candidateBusinessArtifacts,
      nativeHasCounterfactual,
    });
    const nativeReqEv = {};
    for (const req of autoReqsToMutate) {
      const res = resultsById.get(req.id) || {
        status: 'unverified',
        boundCases: [],
        boundAssertions: [],
        gapReason: `原生 ${ts.runnerKind} 未匹配到需求 ${req.id} 的可核验证据`,
      };
      if (res.status === 'verified') {
        const idx = unverifiedReqs.indexOf(req.id);
        if (idx >= 0) unverifiedReqs.splice(idx, 1);
        requirementBindings[req.id] = {
          clause: req.clause,
          kind: req.kind,
          verificationSource: res.verificationSource,
          executedTests: allExecutedFiles,
          passedCases: res.boundCases,
          boundAssertions: res.boundAssertions,
          artifacts: Object.keys(verifiedArtifacts),
        };
        nativeReqEv[req.id] = {
          reqId: req.id,
          clause: req.clause,
          kind: req.kind,
          status: 'verified',
          verificationSource: res.verificationSource,
          passedCases: res.boundCases,
          boundAssertions: res.boundAssertions,
        };
      } else {
        if (!unverifiedReqs.includes(req.id)) unverifiedReqs.push(req.id);
        delete requirementBindings[req.id];
        requirementGapDetails[req.id] = res.gapReason;
        nativeReqEv[req.id] = {
          reqId: req.id,
          clause: req.clause,
          kind: req.kind,
          status: 'unverified',
          gapReason: res.gapReason,
        };
      }
    }
    requirementEvidencePath = join(auditDir, `requirement-evidence-${taskId}.json`);
    atomicWriteJson(requirementEvidencePath, {
      schema: 2,
      ok: unverifiedReqs.length === 0,
      taskId,
      runnerKind: ts.runnerKind,
      contractRevision: contract.revision || 1,
      manifestSha256: passDoc.manifestSha256,
      recordedAt: new Date().toISOString(),
      counterfactualVerified: nativeHasCounterfactual,
      extractedAssertionCount: nativeAssertions.length,
      requirements: nativeReqEv,
      behaviorFailures: [],
    });
  } else if (unverifiedPlatforms.length === 0 && autoReqsToMutate.length > 0) {
    const mutProbe = runSandboxOutputMutationProbe({
      root,
      passDoc,
      frozenFiles: passDoc.frozenFiles,
      candidateBusinessArtifacts,
      allArtifactsAreStaticConstants,
      executedTestSources,
      reqs: autoReqsToMutate,
      allReqs: reqs,
      contract: effectiveContract,
    });
    behaviorFailures = mutProbe.behaviorFailures || [];
    for (const req of autoReqsToMutate) {
      const ev = mutProbe.requirementEvidence?.[req.id];
      if (!ev) continue;
      if (ev.status === 'verified') {
        const idx = unverifiedReqs.indexOf(req.id);
        if (idx >= 0) unverifiedReqs.splice(idx, 1);
        requirementBindings[req.id] = {
          clause: req.clause,
          kind: req.kind,
          verificationSource: ev.verificationSource,
          executedTests: ev.verificationSource === 'autonomous_gap_probe' ? [] : allExecutedFiles,
          passedCases: ev.passedCases || [],
          verifiedScenarios: ev.verifiedScenarios || [],
          artifacts: Object.keys(verifiedArtifacts),
          ...(entrypointsSatisfiedAllReqs
            ? {
                verifiedEntrypoints: entrypointCheck.results.map((r) => ({
                  entryId: r.entryId,
                  rawSpec: r.rawSpec,
                  verificationSource: r.verificationSource,
                })),
              }
            : {}),
        };
      } else if (ev.status === 'failed') {
        delete requirementBindings[req.id];
        requirementGapDetails[req.id] = (ev.failures || []).map((f) => f.detail).join('；') || ev.gapReason || '实测行为失败';
      } else {
        if (!unverifiedReqs.includes(req.id)) unverifiedReqs.push(req.id);
        delete requirementBindings[req.id];
        if (ev.gapReason) requirementGapDetails[req.id] = ev.gapReason;
      }
    }
    for (const failedId of mutProbe.unverifiedReqIds || []) {
      if (!unverifiedReqs.includes(failedId)) unverifiedReqs.push(failedId);
      delete requirementBindings[failedId];
    }

    const firstReqFailPath = join(auditDir, `first-requirement-failure-${taskId}.json`);
    const firstFailPath = join(auditDir, `first-failure-${taskId}.json`);
    if (behaviorFailures.length > 0 && !contract.readOnly) {
      const failPayload = {
        ok: false,
        taskId,
        failureKey: `requirement:${(mutProbe.behaviorFailedReqIds || []).join(',')}`,
        requirementBehaviorFailure: true,
        capturedAt: new Date().toISOString(),
        command: passDoc.command,
        exitCode: 1,
        stdout: '',
        stderr: behaviorFailures.map((f) => f.detail).join('\n'),
        behaviorFailures,
        frozenManifestSha256: passDoc.manifestSha256,
        frozenFileKeys: Object.keys(passDoc.frozenFiles || {}),
        sourceSnapshot: captureSmallSourceContents(root, passDoc.frozenFiles),
      };
      if (!existsSync(firstReqFailPath)) atomicWriteJson(firstReqFailPath, failPayload);
      if (!existsSync(firstFailPath)) atomicWriteJson(firstFailPath, failPayload);
    }

    if (
      behaviorFailures.length === 0 &&
      unverifiedReqs.length === 0 &&
      !contract.readOnly &&
      existsSync(firstReqFailPath)
    ) {
      try {
        const ffDoc = JSON.parse(readFileSync(firstReqFailPath, 'utf8'));
        counterfactualRequirementReintroduction = verifyRequirementCounterfactualReintroductionInSandbox({
          root,
          passDoc,
          firstFailDoc: ffDoc,
          candidateBusinessArtifacts,
          executedTestSources,
          reqs: autoReqsToMutate,
          allReqs: reqs,
          contract: effectiveContract,
        });
      } catch (err) {
        counterfactualRequirementReintroduction = {
          verified: false,
          reason: `COUNTERFACTUAL_REQ_SANDBOX_ERROR:${err instanceof Error ? err.message : String(err)}`,
        };
      }
      if (!counterfactualRequirementReintroduction?.verified) {
        behaviorFailures.push({
          probeId: 'counterfactual-req',
          coversReqIds: autoReqsToMutate.map((r) => r.id),
          detail: `反事实重引入修前旧业务代码未能被当前验收门禁可靠拦截 (${counterfactualRequirementReintroduction?.reason || 'UNKNOWN'})`,
        });
      }
    }

    requirementEvidencePath = join(auditDir, `requirement-evidence-${taskId}.json`);
    atomicWriteJson(requirementEvidencePath, {
      schema: 1,
      ok: behaviorFailures.length === 0 && unverifiedReqs.length === 0,
      taskId,
      contractRevision: contract.revision || 1,
      manifestSha256: passDoc.manifestSha256,
      recordedAt: new Date().toISOString(),
      oracleInfo: mutProbe.oracleInfo || null,
      runtimeTraceSummary: mutProbe.runtimeTraceSummary || null,
      counterfactualReintroduction: counterfactualRequirementReintroduction,
      requirements: mutProbe.requirementEvidence || {},
      behaviorFailures,
    });
  }

  const pendingVerificationItems = [
    ...unverifiedPlatforms.map((p) => `平台待验证:${p}`),
    ...unverifiedReqs.map((r) => `需求待验证:${r}`),
  ];
  if (unverifiedPlatforms.length > 0) {
    if (effectiveRequireFullAcceptRobot && fullAcceptRobotCheck && !fullAcceptRobotCheck.ok) {
      return {
        ok: false,
        code: fullAcceptRobotCheck.code,
        taskId,
        robotReadiness,
        unverifiedPlatforms,
        rejectedReceipts: fullAcceptRobotCheck.rejectedReceipts,
        reason: fullAcceptRobotCheck.reason,
      };
    }
    return {
      ok: false,
      code: 'DELIVERY_PLATFORM_UNVERIFIED',
      unverifiedPlatforms,
      unverifiedRequirements: unverifiedReqs,
      pendingVerificationItems,
      reason: `任务要求的影响平台端尚未提供本轮真实测试或制品证据: ${unverifiedPlatforms.join(', ')}`,
    };
  }
  if (behaviorFailures.length > 0) {
    return {
      ok: false,
      code: 'DELIVERY_REQUIREMENT_BEHAVIOR_FAILED',
      unverifiedPlatforms: [],
      unverifiedRequirements: unverifiedReqs,
      failedRequirements: [...new Set(behaviorFailures.flatMap((f) => f.coversReqIds || []))],
      behaviorFailures,
      requirementEvidencePath,
      reason: `自主缺口补测实锤业务实现未满足需求规则: ${behaviorFailures.map((f) => f.detail).join('；')}`,
    };
  }
  if (unverifiedReqs.length > 0) {
    return {
      ok: false,
      code: 'DELIVERY_REQUIREMENT_UNVERIFIED',
      unverifiedPlatforms: [],
      unverifiedRequirements: unverifiedReqs,
      requirementGapDetails,
      requirementEvidencePath,
      pendingVerificationItems,
      reason: `验收单中存在未被本轮真实测试输入、断言与读回结果证据覆盖的需求项: ${unverifiedReqs.join(', ')}`,
    };
  }

  if (effectiveRequireFullAcceptRobot && fullAcceptRobotCheck && !fullAcceptRobotCheck.ok) {
    return {
      ok: false,
      code: fullAcceptRobotCheck.code,
      taskId,
      robotReadiness,
      rejectedReceipts: fullAcceptRobotCheck.rejectedReceipts,
      reason: fullAcceptRobotCheck.reason,
    };
  }

  const qaGate = runDeliveryQaReportGate({ root, auditDir, taskId, qaReports, auditQaReports, qaAuditOptions });
  if (qaGate.blocked) return qaGate.failure;

  const deferredRequirementSummaries = deferredReqs.map((r) => ({
    id: r.id,
    clause: r.clause,
    reason: r.deferredReason || '',
    phase: r.deferredPhase || 'phase-2',
  }));
  const deliveryReportPath = join(auditDir, `delivery-qualified-${taskId}.json`);
  const bossBriefLines = buildBossDeliveryReport({
    outcomeSummary: contract.plainRequest,
    passedTestsCount: totalRealPassed,
    manifestSha256: passDoc.manifestSha256,
    cleanReplayVerified,
    evidencePath: deliveryReportPath,
    unverifiedItems: cleanUnverifiedItems,
    pendingDecisions,
    deferredRequirements: deferredRequirementSummaries,
    deferredPlatforms,
  });

  const deliveryDoc = {
    ok: true,
    schema: 3,
    taskId,
    contractRevision: contract.revision || 1,
    qualifiedAt: new Date().toISOString(),
    manifestSha256: passDoc.manifestSha256,
    requirementsCount: reqs.length,
    requirementBindings,
    deferredRequirements: deferredRequirementSummaries,
    deferredPlatforms,
    requirementEvidencePath,
    counterfactualRequirementReintroduction,
    platformBindings,
    entrypointEvidencePath: entrypointCheck.evidencePath || null,
    entrypointVerifications: entrypointCheck.results || [],
    counterfactualEntrypointReintroduction: entrypointCheck.counterfactualReintroduction || null,
    artifactBindingsVerified: verifiedArtifacts,
    passedCases: allPassedCases,
    totalRealPassed,
    mandatoryRegressionsVerified: passDoc.mandatoryRegressionsVerified || [],
    unverifiedItems: cleanUnverifiedItems,
    pendingDecisions,
    metrics: measuredMetrics,
    ...(bindingManifest.present ? { bindingManifestPath: bindingManifest.manifestPath } : {}),
    ...(fullAcceptRobotCheck?.ok ? { fullAcceptRobotVerification: fullAcceptRobotCheck.summary } : {}),
    ...(qaGate.summary ? { qaAudit: qaGate.summary } : {}),
    bossBriefLines,
  };
  atomicWriteJson(deliveryReportPath, deliveryDoc);

  return {
    ok: true,
    code: 'DELIVERY_QUALIFIED',
    deliveryReportPath,
    ...deliveryDoc,
  };
}

export function runAutonomousTaskCycle({
  projectDir,
  taskId = `auto-${Date.now()}`,
  plainRequest,
  verifyCmd,
  verifyArgs = [],
  adjacentVerifyArgs = [],
  onReworkRequired = null,
  budget = {},
  requiredPermissions = [],
  grantedPermissions = [],
  unverifiedItems = [],
  pendingDecisions = [],
}) {
  if (!projectDir || !plainRequest || !verifyCmd) {
    throw new Error('AUTO_CYCLE_ARGS_REQUIRED');
  }
  const root = resolve(projectDir);
  const maxIterations = Number(budget.maxIterations) > 0 ? Number(budget.maxIterations) : 4;
  const maxDurationMs = Number(budget.maxDurationMs) > 0 ? Number(budget.maxDurationMs) : 120_000;
  const startedAt = Date.now();

  const existing = findExistingContract(root, taskId);
  const intakeRes = existing
    ? { contract: existing.contract, auditDir: existing.auditDir }
    : generateOnePageContract({ projectDir: root, taskId, plainRequest });
  const readOnly = Boolean(intakeRes.contract.readOnly);
  const auditDir = intakeRes.auditDir;

  const grantedSet = new Set(grantedPermissions || []);
  const missingPerms = (requiredPermissions || []).filter((p) => !grantedSet.has(p));
  if (missingPerms.length > 0) {
    let localVerificationPassed = false;
    const canSafelyRunPureLocalTests = isPureReadOnlyLocalTestInvocation(root, verifyCmd, verifyArgs);
    if (canSafelyRunPureLocalTests) {
      const localOnlyCheck = freezeAndVerifyCandidate({
        projectDir: root,
        taskId,
        verifyCmd,
        verifyArgs,
        readOnly: true,
        allowPartialDebug: true,
        failureKey: 'pre-perm-local-only',
      });
      localVerificationPassed = Boolean(localOnlyCheck.ok);
    }
    invalidateTaskVerifyPass(auditDir, taskId, 'PERMISSION_GAP_UNVERIFIED', 'permission-preflight');
    const gapPath = join(auditDir, `gap-report-${taskId}.json`);
    atomicWriteJson(gapPath, {
      ok: false,
      code: 'PERMISSION_GAP_UNVERIFIED',
      taskId,
      blockedBeforeExecution: !canSafelyRunPureLocalTests,
      localVerificationPassed,
      unverifiedGaps: missingPerms,
      recordedAt: new Date().toISOString(),
    });
    return {
      ok: false,
      code: 'PERMISSION_GAP_UNVERIFIED',
      blockedBeforeExecution: !canSafelyRunPureLocalTests,
      localVerificationPassed,
      unverifiedGaps: missingPerms,
      gapReportPath: gapPath,
      history: [],
    };
  }

  const history = [];
  for (let iter = 1; iter <= maxIterations; iter++) {
    if (Date.now() - startedAt > maxDurationMs) {
      invalidateTaskVerifyPass(auditDir, taskId, 'BUDGET_EXHAUSTED', 'budget-guard');
      const gapPath = join(auditDir, `gap-report-${taskId}.json`);
      atomicWriteJson(gapPath, {
        ok: false,
        code: 'BUDGET_EXHAUSTED',
        taskId,
        iterationsCompleted: iter - 1,
        elapsedMs: Date.now() - startedAt,
        history,
      });
      return {
        ok: false,
        code: 'BUDGET_EXHAUSTED',
        gapReportPath: gapPath,
        history,
      };
    }

    const mainVerify = freezeAndVerifyCandidate({
      projectDir: root,
      taskId,
      verifyCmd,
      verifyArgs,
      readOnly,
      failureKey: 'primary-verify',
    });

    const issues = [];
    if (!mainVerify.ok) {
      issues.push({ source: 'primary_verify', code: mainVerify.code, detail: mainVerify });
    } else if (Array.isArray(adjacentVerifyArgs) && adjacentVerifyArgs.length > 0 && !readOnly) {
      const adjVerify = freezeAndVerifyCandidate({
        projectDir: root,
        taskId,
        verifyCmd,
        verifyArgs: adjacentVerifyArgs,
        allowPartialDebug: true,
        failureKey: 'adjacent-healthy-verify',
      });
      if (!adjVerify.ok) {
        issues.push({ source: 'adjacent_verify', code: adjVerify.code, detail: adjVerify });
      } else {
        const finalMainVerify = freezeAndVerifyCandidate({
          projectDir: root,
          taskId,
          verifyCmd,
          verifyArgs,
          failureKey: 'primary-verify',
        });
        if (!finalMainVerify.ok) {
          issues.push({ source: 'final_primary_verify', code: finalMainVerify.code, detail: finalMainVerify });
        }
      }
    }

    history.push({ iteration: iter, ok: issues.length === 0, issues: issues.map((x) => ({ source: x.source, code: x.code })) });

    if (issues.length === 0) {
      const measured = readTaskInteractionMetrics(auditDir, taskId);
      const delivery = evaluateTaskDelivery({
        projectDir: root,
        taskId,
        unverifiedItems,
        pendingDecisions,
        humanRelayCount: measured.humanRelayCount,
        midTaskTechQuestions: measured.midTaskTechQuestions,
      });
      if (delivery.ok) {
        const breakerPath = join(auditDir, 'circuit-breaker.json');
        if (existsSync(breakerPath)) {
          try {
            const breaker = JSON.parse(readFileSync(breakerPath, 'utf8'));
            let cleared = false;
            const prefix = `${buildBreakerScopeKey(root, taskId, '').slice(0, -1)}`;
            for (const key of Object.keys(breaker)) {
              if (key.startsWith(prefix) && key.includes('::delivery:') && Number(breaker[key]?.strikes || 0) > 0) {
                breaker[key] = { ...breaker[key], strikes: 0, passedAt: new Date().toISOString() };
                cleared = true;
              }
            }
            if (cleared) atomicWriteJson(breakerPath, breaker);
          } catch {}
        }
        return {
          ok: true,
          code: delivery.code,
          iterations: iter,
          delivery,
          bossBriefLines: delivery.bossBriefLines || [],
          history,
        };
      }
      const deliveryFailureKey = `delivery:${delivery.code}`;
      const breakerPath = join(auditDir, 'circuit-breaker.json');
      const breaker = existsSync(breakerPath) ? JSON.parse(readFileSync(breakerPath, 'utf8')) : {};
      const scopeKey = buildBreakerScopeKey(root, taskId, deliveryFailureKey);
      const nextStrikes = Number(breaker[scopeKey]?.strikes || 0) + 1;
      breaker[scopeKey] = {
        strikes: nextStrikes,
        taskId,
        failureKey: deliveryFailureKey,
        lastFailureCode: delivery.code,
        lastFailedAt: new Date().toISOString(),
      };
      atomicWriteJson(breakerPath, breaker);
      if (nextStrikes >= 2) {
        const vpPath = join(auditDir, `verify-pass-${taskId}.json`);
        if (existsSync(vpPath)) {
          try {
            const vp = JSON.parse(readFileSync(vpPath, 'utf8'));
            atomicWriteJson(vpPath, {
              ...vp,
              deliveryBlockedCode: 'TWO_STRIKE_PREMISE_CHECK_REQUIRED',
              deliveryBlockedReason: `交付阶段连续失败 ${nextStrikes} 次触发两败熔断 (${delivery.code})`,
            });
          } catch {}
        }
        issues.push({
          source: 'delivery_circuit_breaker',
          code: 'TWO_STRIKE_PREMISE_CHECK_REQUIRED',
          detail: { ...delivery, strikes: nextStrikes, failureKey: deliveryFailureKey },
        });
      } else {
        if (delivery.code === 'DELIVERY_UNVERIFIED_GAPS_REMAINING') {
          const vpPath = join(auditDir, `verify-pass-${taskId}.json`);
          if (existsSync(vpPath)) {
            try {
              const vp = JSON.parse(readFileSync(vpPath, 'utf8'));
              atomicWriteJson(vpPath, {
                ...vp,
                deliveryBlockedCode: delivery.code,
                deliveryBlockedUnverifiedItems: delivery.unverifiedItems || unverifiedItems,
                deliveryBlockedReason: delivery.reason || '仍存在未验证缺口，禁止整单合格',
              });
            } catch {}
          }
        }
        issues.push({ source: 'delivery_binding', code: delivery.code, detail: delivery });
      }
      history[history.length - 1] = {
        iteration: iter,
        ok: false,
        issues: issues.map((x) => ({ source: x.source, code: x.code })),
      };
    }

    const blockedByBreaker = issues.some(
      (i) =>
        i.code === 'TWO_STRIKE_PREMISE_CHECK_REQUIRED' ||
        i.code === 'READ_ONLY_UNEXECUTED_CANNOT_GUARANTEE_ORIGINAL_IMMUTABLE' ||
        i.code === 'READ_ONLY_MUTATION_BLOCKED',
    );
    const feedbackPath = join(auditDir, `rework-feedback-${taskId}.json`);
    atomicWriteJson(feedbackPath, {
      taskId,
      iteration: iter,
      recordedAt: new Date().toISOString(),
      blockedByBreaker,
      issues,
    });

    if (blockedByBreaker || typeof onReworkRequired !== 'function' || iter === maxIterations) {
      return {
        ok: false,
        code: issues[0].code,
        iterations: iter,
        reworkFeedbackPath: feedbackPath,
        issues,
        history,
      };
    }

    onReworkRequired({ taskId, iteration: iter, issues, feedbackPath });
  }

  return { ok: false, code: 'MAX_ITERATIONS_REACHED', history };
}

function parseBoolFlag(val, defaultVal = false) {
  if (val === undefined || val === null) return defaultVal;
  if (typeof val === 'boolean') return val;
  const s = String(val).trim().toLowerCase();
  if (s === 'true' || s === '1' || s === 'yes' || s === 'on') return true;
  if (s === 'false' || s === '0' || s === 'no' || s === 'off') return false;
  throw new Error(`INVALID_BOOLEAN_FLAG:${val}`);
}

const STUDIO_CLI_COMMANDS = [
  'intake',
  'amend-intake',
  'acquire-lease',
  'release-lease',
  'freeze-and-verify',
  'verify-frozen',
  'checkpoint',
  'resume',
  'backfill-lesson',
  'sync-regressions',
  'audit-verify-skill',
  'audit-qa-report',
  'record-interaction',
  'verify-delivery',
  'verify-bundle',
  'auto-cycle',
];

const STUDIO_CLI_BOOL_FLAGS = new Set([
  'amend', 'read-only', 'partial-debug', 'allow-partial-debug',
  'bootstrap', 'update-map', 'scan-fake-green', 'audit-qa-reports', 'clean-replay',
  'auto-entrypoint-probe', 'pure-lf', 'can-write', 'can-exec', 'help',
  'require-robot', 'require-full-accept-robot', 'allow-headless-ci',
]);

const STUDIO_CLI_BOOL_VALUE_RE = /^(?:true|false|1|0|yes|no|on|off)$/i;

const STUDIO_CLI_COMMAND_USAGE = {
  intake: 'intake [--project <dir>] ["<需求描述>"] [--task-id <id>] [--amend --contract <path>] [--defer REQ-1,REQ-2 --reason "<原因>" [--phase phase-2]] [--platforms a,b]',
  'amend-intake': 'amend-intake [--project <dir>] ["<补充要求>"] (--contract <path> | --task-id <id>)',
  'acquire-lease': 'acquire-lease <coordDir> --resource <res> --owner <owner> [--ttl-ms 120000]',
  'release-lease': 'release-lease <coordDir> --resource <res> --token <tok> --generation <n> [--next-owner <owner>]',
  'freeze-and-verify': 'freeze-and-verify [--project <dir>] (--contract <path> | --task-id <id>) --cmd <exe> [--arg <a1> ...] [--read-only]',
  'verify-frozen': 'verify-frozen [--project <dir>]',
  checkpoint: 'checkpoint [--project <dir>] (--contract <path> | --task-id <id>) --coord-dir <dir> --resource <res> --token <tok> --generation <n> --phase <phase> --next "<下一步>"',
  resume: 'resume [--project <dir>] --coord-dir <dir> --resource <res> --owner <owner> [--can-write] [--can-exec]',
  'backfill-lesson': 'backfill-lesson [--project <dir>] [--contract <path> | --task-id <id>] --defect-id <id> --symptom "<症状>" --root-cause "<根因>" --regression-test <rel> --first-failure <rel> --fix-pass <rel>',
  'sync-regressions': 'sync-regressions [--project <dir>] --defect-id <id> --regression-test <rel> [--verify-cmd <exe> --verify-arg <arg>]',
  'audit-verify-skill': 'audit-verify-skill [--project <dir>] [--bootstrap] [--update-map] [--scan-fake-green true|false] [--require-robot true|false] [--script <path> ...]',
  'audit-qa-report': 'audit-qa-report [--project <dir>] [--report <path> ...] [<reportPath> ...] [--platform <plat>] [--allow-headless-ci] [--min-passing-screenshots 1] [--min-screenshot-width 200] [--min-screenshot-height 200] [--max-unresolved-ratio 0.10] [--min-progress-ratio 0.50] [--max-consecutive-stalls 3] [--min-bars-baseline 50] [--max-left-blank-ratio 0.15] [--min-filled-ratio 0.90]',
  'record-interaction': 'record-interaction [--project <dir>] (--contract <path> | --task-id <id>) --kind <kind> [--detail "<说明>"]',
  'verify-delivery': 'verify-delivery [--project <dir>] (--contract <path> | --task-id <id>) [--bindings <path>] [--clean-replay] [--qa-report <path> ...] [--audit-qa-reports true|false] [--require-full-accept-robot true|false]',
  'verify-bundle': 'verify-bundle <bundleDir> <manifestPath> [--pure-lf] [--min-files <n>]',
  'auto-cycle': 'auto-cycle [--project <dir>] (--contract <path> | --task-id <id>) --request "<需求>" --cmd <exe> [--arg <a1> ...]',
};

function formatStudioCliHelp(targetCmd = '') {
  const lines = [
    'Studio Deterministic Governance Engine CLI (studio-engine.mjs)',
    'Usage: node studio-engine.mjs <command> [options]',
    '',
  ];
  if (targetCmd && STUDIO_CLI_COMMAND_USAGE[targetCmd]) {
    lines.push(`Command [${targetCmd}]:`, `  node studio-engine.mjs ${STUDIO_CLI_COMMAND_USAGE[targetCmd]}`, '');
  }
  lines.push(
    'Common Options:',
    '  --project <dir>, --project-dir <dir>  指定项目根目录（也可作为第 1 个位置参数传入）',
    '  --contract <path>                     从合同 JSON 解析 taskId（合同在 <proj>/.audit/contract-*.json 时可自动推断项目目录）',
    '  --help, -h                            查看帮助信息与 6 条最常用一行命令速查',
    '',
    '6 条最常用一行命令速查:',
    '  1. 开工立合同 (intake):',
    '     node studio-engine.mjs intake --project <dir> "需求描述"',
    '  2. 中途追加限制 (intake --amend):',
    '     node studio-engine.mjs intake --amend <dir> "补充要求" --contract <dir>/.audit/contract-<taskId>.json',
    '  3. 冻结源码并跑真实验证 (freeze-and-verify):',
    '     node studio-engine.mjs freeze-and-verify --project <dir> --contract <dir>/.audit/contract-<taskId>.json --cmd node --arg --test',
    '  4. 交付总验收与三行简报 (verify-delivery):',
    '     node studio-engine.mjs verify-delivery --project <dir> --contract <dir>/.audit/contract-<taskId>.json',
    '  5. 保存带租约检查点 (checkpoint):',
    '     node studio-engine.mjs checkpoint --project <dir> --contract <dir>/.audit/contract-<taskId>.json --coord-dir <coord> --resource <res> --token <tok> --generation <n> --phase in_progress --next "下一步"',
    '  6. 断线/换窗安全续跑 (resume):',
    '     node studio-engine.mjs resume --project <dir> --coord-dir <coord> --resource <res> --owner <win> --can-write --can-exec',
    '',
    `Available Commands (${STUDIO_CLI_COMMANDS.length}):`,
    `  ${STUDIO_CLI_COMMANDS.join(', ')}`,
    '  QA 假绿机械审计 (audit-qa-report):',
    '    node studio-engine.mjs audit-qa-report --project <dir> [--report <qa-report.json>]',
  );
  return lines.join('\n');
}

function inferProjectDirFromContract(contractPath) {
  if (typeof contractPath !== 'string' || !contractPath.trim()) return '';
  const abs = resolve(contractPath.trim());
  const fileName = basename(abs);
  const parentDir = dirname(abs);
  if (/^contract-.+\.json$/i.test(fileName) && basename(parentDir) === '.audit') {
    return dirname(parentDir);
  }
  return '';
}

function resolveProjectDir(flags, positional = [], { allowPositional = true } = {}) {
  const explicit =
    (typeof flags['project-dir'] === 'string' && flags['project-dir'].trim()) ||
    (typeof flags.project === 'string' && flags.project.trim()) ||
    '';
  if (explicit) return explicit;
  if (allowPositional && typeof positional[0] === 'string' && positional[0].trim()) {
    return positional[0].trim();
  }
  if (typeof flags.contract === 'string' && flags.contract.trim()) {
    return inferProjectDirFromContract(flags.contract);
  }
  return '';
}

function resolveTaskIdFromFlags(projectDir, flags) {
  const explicitTaskId = typeof flags['task-id'] === 'string' ? flags['task-id'].trim() : '';
  const hasContractFlag = flags.contract !== undefined && flags.contract !== null && flags.contract !== false;
  if (!hasContractFlag) return explicitTaskId;
  if (typeof flags.contract !== 'string' || !flags.contract.trim()) {
    throw new Error('CLI_INVALID_CONTRACT_FILE');
  }
  const rawContractPath = flags.contract.trim();
  let resolvedContractPath = rawContractPath;
  if (!isAbsolute(rawContractPath)) {
    const fromProject = projectDir ? resolve(projectDir, rawContractPath) : '';
    resolvedContractPath = fromProject && existsSync(fromProject) ? fromProject : resolve(rawContractPath);
  }
  if (!existsSync(resolvedContractPath)) {
    throw new Error(`CLI_INVALID_CONTRACT_FILE:${rawContractPath}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(resolvedContractPath, 'utf8'));
  } catch {
    throw new Error(`CLI_INVALID_CONTRACT_FILE:${rawContractPath}`);
  }
  const contractTaskId = typeof parsed?.taskId === 'string' ? parsed.taskId.trim() : '';
  if (!contractTaskId) {
    throw new Error(`CLI_INVALID_CONTRACT_FILE:${rawContractPath}`);
  }
  if (explicitTaskId && explicitTaskId !== contractTaskId) {
    throw new Error(`CLI_TASK_ID_CONTRACT_MISMATCH:${explicitTaskId}!=${contractTaskId}`);
  }
  return contractTaskId;
}

function parseCliFlags(argv) {
  const positional = [];
  const flags = {};
  const multi = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (a === '-h') {
      flags.help = true;
      continue;
    }
    if (a.startsWith('--')) {
      const eqIdx = a.indexOf('=');
      if (eqIdx > 2) {
        const k = a.slice(2, eqIdx);
        const v = a.slice(eqIdx + 1);
        flags[k] = v;
        if (!multi[k]) multi[k] = [];
        multi[k].push(v);
        continue;
      }
      const k = a.slice(2);
      const next = argv[i + 1];
      if (k === 'arg' || k === 'verify-arg') {
        if (next !== undefined) {
          flags[k] = next;
          if (!multi[k]) multi[k] = [];
          multi[k].push(next);
          i++;
        }
        continue;
      }
      if (STUDIO_CLI_BOOL_FLAGS.has(k)) {
        if (next !== undefined && STUDIO_CLI_BOOL_VALUE_RE.test(next)) {
          flags[k] = next;
          if (!multi[k]) multi[k] = [];
          multi[k].push(next);
          i++;
        } else {
          flags[k] = true;
        }
        continue;
      }
      if (next !== undefined && !next.startsWith('--') && next !== '-h') {
        flags[k] = next;
        if (!multi[k]) multi[k] = [];
        multi[k].push(next);
        i++;
      }
    } else {
      positional.push(a);
    }
  }
  return { positional, flags, multi };
}

function runCli(argv) {
  const cmd = argv[0];
  const { positional, flags, multi } = parseCliFlags(argv.slice(1));
  if (!cmd) {
    console.error(
      JSON.stringify({
        ok: false,
        error: 'MISSING_COMMAND',
        commands: STUDIO_CLI_COMMANDS,
      }),
    );
    process.exit(2);
  }
  if (cmd === '--help' || cmd === '-h' || cmd === 'help') {
    if (cmd === 'help' && positional[0]) {
      if (!STUDIO_CLI_COMMANDS.includes(positional[0])) {
        console.error(JSON.stringify({ ok: false, error: `UNKNOWN_COMMAND:${positional[0]}` }));
        process.exit(2);
      }
      console.log(formatStudioCliHelp(positional[0]));
      process.exit(0);
    }
    console.log(formatStudioCliHelp());
    process.exit(0);
  }
  try {
    if (parseBoolFlag(flags.help, false)) {
      if (!STUDIO_CLI_COMMANDS.includes(cmd)) {
        console.error(JSON.stringify({ ok: false, error: `UNKNOWN_COMMAND:${cmd}` }));
        process.exit(2);
      }
      console.log(formatStudioCliHelp(cmd));
      process.exit(0);
    }
    if (cmd === 'intake' || cmd === 'amend-intake') {
      if (typeof flags.defer === 'string' && flags.defer.trim()) {
        const projectDir = resolveProjectDir(flags, positional);
        const taskId = resolveTaskIdFromFlags(projectDir, flags);
        if (!projectDir || !taskId) throw new Error('CLI_DEFER_REQUIRES_PROJECT_AND_TASK');
        const reqIds = flags.defer.split(',').map((s) => s.trim()).filter(Boolean);
        const res = deferContractRequirements({
          projectDir,
          taskId,
          reqIds,
          reason: typeof flags.reason === 'string' ? flags.reason : '',
          phase: typeof flags.phase === 'string' ? flags.phase : 'phase-2',
        });
        console.log(JSON.stringify(res, null, 2));
        return;
      }
      const hasExplicitProject =
        (typeof flags['project-dir'] === 'string' && flags['project-dir'].trim().length > 0) ||
        (typeof flags.project === 'string' && flags.project.trim().length > 0);
      const inferOnlyFromContract =
        !hasExplicitProject &&
        typeof flags.contract === 'string' &&
        flags.contract.trim().length > 0 &&
        !flags.request &&
        positional.length === 1 &&
        Boolean(inferProjectDirFromContract(flags.contract));
      const projectDir = resolveProjectDir(flags, positional, { allowPositional: !inferOnlyFromContract });
      const plainRequest =
        (typeof flags.request === 'string' && flags.request) ||
        (hasExplicitProject || inferOnlyFromContract ? positional[0] : positional[1]);
      if (!projectDir || !plainRequest) throw new Error('CLI_INTAKE_REQUIRES_PROJECT_AND_REQUEST');
      const platforms =
        typeof flags.platforms === 'string'
          ? flags.platforms.split(',').map((s) => s.trim()).filter(Boolean)
          : undefined;
      if (cmd === 'amend-intake' || parseBoolFlag(flags.amend, false)) {
        const taskId = resolveTaskIdFromFlags(projectDir, flags);
        if (!taskId) {
          throw new Error('CLI_AMEND_REQUIRES_TASK_ID');
        }
        const res = amendOnePageContract({
          projectDir,
          taskId,
          additionalRequest: plainRequest,
          platforms,
          positiveCases: multi.positive || [],
          negativeCases: multi.negative || [],
          eventId: typeof flags['event-id'] === 'string' ? flags['event-id'] : '',
        });
        console.log(JSON.stringify(res, null, 2));
        return;
      }
      const res = generateOnePageContract({
        projectDir,
        taskId: typeof flags['task-id'] === 'string' ? flags['task-id'] : undefined,
        plainRequest,
        platforms,
        positiveCases: multi.positive || [],
        negativeCases: multi.negative || [],
        eventId: typeof flags['event-id'] === 'string' ? flags['event-id'] : '',
      });
      console.log(JSON.stringify({ ok: true, ...res }, null, 2));
      return;
    }
    if (cmd === 'acquire-lease') {
      const coordDir = flags['coord-dir'] || positional[0];
      const resource = flags.resource;
      const owner = flags.owner;
      if (!coordDir || !resource || !owner) throw new Error('CLI_ACQUIRE_LEASE_MISSING_ARGS');
      const res = acquireStudioLease({
        coordDir,
        resource,
        owner,
        ttlMs: flags['ttl-ms'] ? Number(flags['ttl-ms']) : 120_000,
        now: flags.now ? Number(flags.now) : Date.now(),
      });
      console.log(JSON.stringify(res, null, 2));
      if (!res.acquired) process.exit(1);
      return;
    }
    if (cmd === 'release-lease') {
      const coordDir = flags['coord-dir'] || positional[0];
      if (!coordDir || !flags.resource || !flags.token || !flags.generation) throw new Error('CLI_RELEASE_LEASE_MISSING_ARGS');
      const res = releaseStudioLease({
        coordDir,
        resource: flags.resource,
        token: flags.token,
        generation: Number(flags.generation),
        reason: typeof flags.reason === 'string' ? flags.reason : 'handover',
        nextOwner: typeof flags['next-owner'] === 'string' ? flags['next-owner'] : null,
        now: flags.now ? Number(flags.now) : Date.now(),
      });
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    if (cmd === 'freeze-and-verify') {
      const projectDir = resolveProjectDir(flags, positional);
      const taskId = resolveTaskIdFromFlags(projectDir, flags);
      if (!projectDir || !taskId || !flags.cmd) throw new Error('CLI_FREEZE_VERIFY_MISSING_ARGS');
      const res = freezeAndVerifyCandidate({
        projectDir,
        taskId,
        verifyCmd: flags.cmd,
        verifyArgs: multi.arg || [],
        failureKey: typeof flags['failure-key'] === 'string' ? flags['failure-key'] : 'default-check',
        premiseResetNote: typeof flags['premise-note'] === 'string' ? flags['premise-note'] : '',
        premiseEvidenceRelPath: typeof flags['premise-evidence'] === 'string' ? flags['premise-evidence'] : '',
        readOnly: parseBoolFlag(flags['read-only'], false),
        allowPartialDebug: parseBoolFlag(flags['partial-debug'] ?? flags['allow-partial-debug'], false),
      });
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exit(1);
      return;
    }
    if (cmd === 'verify-frozen') {
      const projectDir = resolveProjectDir(flags, positional);
      if (!projectDir) throw new Error('CLI_VERIFY_FROZEN_MISSING_PROJECT_DIR');
      const res = verifyFrozenCandidateUnchanged(projectDir);
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exit(1);
      return;
    }
    if (cmd === 'checkpoint') {
      const projectDir = resolveProjectDir(flags, positional);
      const taskId = resolveTaskIdFromFlags(projectDir, flags);
      if (!projectDir || !flags['coord-dir'] || !flags.resource || !flags.token || !flags.generation || !taskId || !flags.phase || !flags.next) {
        throw new Error('CLI_CHECKPOINT_MISSING_ARGS');
      }
      const res = saveStudioCheckpoint({
        projectDir,
        coordDir: flags['coord-dir'],
        resource: flags.resource,
        lease: { token: flags.token, generation: Number(flags.generation), owner: typeof flags.owner === 'string' ? flags.owner : 'cli-owner' },
        taskId,
        phase: flags.phase,
        verified: typeof flags.verified === 'string' ? flags.verified.split(',').map((s) => s.trim()).filter(Boolean) : [],
        unverified: typeof flags.unverified === 'string' ? flags.unverified.split(',').map((s) => s.trim()).filter(Boolean) : [],
        pendingEffects: typeof flags['pending-effects'] === 'string' ? JSON.parse(flags['pending-effects']) : [],
        nextStep: flags.next,
        now: flags.now ? Number(flags.now) : Date.now(),
      });
      console.log(JSON.stringify({ ok: true, ...res }, null, 2));
      return;
    }
    if (cmd === 'resume') {
      const projectDir = resolveProjectDir(flags, positional);
      if (!projectDir || !flags['coord-dir'] || !flags.resource || !flags.owner) {
        throw new Error('CLI_RESUME_MISSING_ARGS');
      }
      const res = resumeStudioCheckpoint({
        projectDir,
        coordDir: flags['coord-dir'],
        resource: flags.resource,
        newOwner: flags.owner,
        capabilities: {
          canWrite: parseBoolFlag(flags['can-write'], false),
          canExec: parseBoolFlag(flags['can-exec'], false),
        },
        additionalRequest: typeof flags['additional-request'] === 'string' ? flags['additional-request'] : '',
        eventId: typeof flags['event-id'] === 'string' ? flags['event-id'] : '',
        now: flags.now ? Number(flags.now) : Date.now(),
      });
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exit(1);
      return;
    }
    if (cmd === 'backfill-lesson') {
      const projectDir = resolveProjectDir(flags, positional);
      const taskId = resolveTaskIdFromFlags(projectDir, flags);
      if (
        !projectDir ||
        !flags['defect-id'] ||
        !flags.symptom ||
        !flags['root-cause'] ||
        !flags['regression-test'] ||
        !flags['first-failure'] ||
        !flags['fix-pass']
      ) {
        throw new Error('CLI_BACKFILL_LESSON_MISSING_ARGS');
      }
      const res = backfillStudioLesson({
        projectDir,
        taskId: taskId || undefined,
        defectId: flags['defect-id'],
        symptom: flags.symptom,
        rootCause: flags['root-cause'],
        regressionTestRelPath: flags['regression-test'],
        firstFailureEvidenceRelPath: flags['first-failure'],
        fixPassEvidenceRelPath: flags['fix-pass'],
        regressionVerifyCmd: typeof flags['verify-cmd'] === 'string' ? flags['verify-cmd'] : undefined,
        regressionVerifyArgs: multi['verify-arg'] || undefined,
      });
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    if (cmd === 'sync-regressions') {
      const projectDir = resolveProjectDir(flags, positional);
      if (!projectDir || !flags['defect-id'] || !flags['regression-test']) {
        throw new Error('CLI_SYNC_REGRESSIONS_MISSING_ARGS');
      }
      const res = syncProjectRegressionGate({
        projectDir,
        defectId: flags['defect-id'],
        symptom: typeof flags.symptom === 'string' ? flags.symptom : '',
        regressionTestRelPath: flags['regression-test'],
        requiredCases: multi.case || [],
        verifyCmd: typeof flags['verify-cmd'] === 'string' ? flags['verify-cmd'] : undefined,
        verifyArgs: multi['verify-arg'] || undefined,
        supersedeDefectId: typeof flags['supersede-id'] === 'string' ? flags['supersede-id'] : '',
        supersedeReason: typeof flags['supersede-reason'] === 'string' ? flags['supersede-reason'] : '',
      });
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    if (cmd === 'audit-verify-skill') {
      const projectDir = resolveProjectDir(flags, positional);
      if (!projectDir) throw new Error('CLI_AUDIT_VERIFY_SKILL_MISSING_PROJECT');
      const res = auditOrBootstrapVerifySkill({
        projectDir,
        appName: typeof flags['app-name'] === 'string' ? flags['app-name'] : '',
        entryRelPath: typeof flags.entry === 'string' ? flags.entry : '',
        expectedSubcommand: typeof flags.subcommand === 'string' ? flags.subcommand : '',
        bootstrapIfMissing: parseBoolFlag(flags.bootstrap, false),
        updateOnDrift: parseBoolFlag(flags['update-map'], false),
        scanFakeGreenScripts: parseBoolFlag(flags['scan-fake-green'], true),
        scriptPaths: multi.script || [],
        requireRobot: parseBoolFlag(flags['require-robot'], false),
      });
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exit(1);
      return;
    }
    if (cmd === 'audit-qa-report') {
      let projectDir =
        (typeof flags['project-dir'] === 'string' && flags['project-dir'].trim()) ||
        (typeof flags.project === 'string' && flags.project.trim()) ||
        '';
      const reportPaths = [...(multi.report || [])];
      for (const pos of positional) {
        const trimmed = String(pos || '').trim();
        if (!trimmed) continue;
        if (!projectDir && !/\.json$/i.test(trimmed) && existsSync(trimmed)) {
          let isDir = false;
          try {
            isDir = statSync(trimmed).isDirectory();
          } catch {}
          if (isDir) {
            projectDir = trimmed;
            continue;
          }
        }
        reportPaths.push(trimmed);
      }
      if (!projectDir && reportPaths.length === 0) {
        throw new Error('CLI_AUDIT_QA_REPORT_MISSING_TARGET');
      }
      const parseNumOpt = (flagName) => {
        if (flags[flagName] === undefined) return undefined;
        const n = Number(flags[flagName]);
        if (!Number.isFinite(n)) throw new Error(`INVALID_NUMERIC_FLAG:${flagName}=${flags[flagName]}`);
        return n;
      };
      const options = {
        maxUnresolvedRatio: parseNumOpt('max-unresolved-ratio'),
        minProgressRatio: parseNumOpt('min-progress-ratio'),
        maxConsecutiveStalls: parseNumOpt('max-consecutive-stalls'),
        tailDeadWindow: parseNumOpt('tail-dead-window'),
        minBarsBaseline: parseNumOpt('min-bars-baseline'),
        maxLeftBlankRatio: parseNumOpt('max-left-blank-ratio'),
        minFilledRatio: parseNumOpt('min-filled-ratio'),
        targetPlatform: typeof flags.platform === 'string' ? flags.platform.trim() : '',
        allowHeadlessCi: parseBoolFlag(flags['allow-headless-ci'], false),
        minPassingScreenshots: parseNumOpt('min-passing-screenshots'),
        minScreenshotWidth: parseNumOpt('min-screenshot-width'),
        minScreenshotHeight: parseNumOpt('min-screenshot-height'),
      };
      const res = auditQaReport({
        projectDir,
        reportPaths,
        options,
      });
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exit(1);
      return;
    }
    if (cmd === 'record-interaction') {
      const projectDir = resolveProjectDir(flags, positional);
      const taskId = resolveTaskIdFromFlags(projectDir, flags);
      if (!projectDir || !taskId || !flags.kind) {
        throw new Error('CLI_RECORD_INTERACTION_MISSING_ARGS');
      }
      const res = recordTaskInteractionEvent({
        projectDir,
        taskId,
        kind: flags.kind,
        detail: typeof flags.detail === 'string' ? flags.detail : '',
        eventId: typeof flags['event-id'] === 'string' ? flags['event-id'] : '',
      });
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    if (cmd === 'verify-delivery') {
      const projectDir = resolveProjectDir(flags, positional);
      const taskId = resolveTaskIdFromFlags(projectDir, flags);
      if (!projectDir || !taskId) throw new Error('CLI_VERIFY_DELIVERY_MISSING_ARGS');
      const res = evaluateTaskDelivery({
        projectDir,
        taskId,
        cleanReplayVerified: parseBoolFlag(flags['clean-replay'], false),
        allowAutoEntrypointProbe: parseBoolFlag(flags['auto-entrypoint-probe'], true),
        unverifiedItems: multi.unverified || [],
        pendingDecisions: multi.decision || [],
        qaReports: [...(multi['qa-report'] || []), ...(multi.report || [])],
        auditQaReports: parseBoolFlag(flags['audit-qa-reports'], true),
        bindingManifestPath: typeof flags.bindings === 'string' ? flags.bindings : '',
        requireFullAcceptRobot:
          flags['require-full-accept-robot'] !== undefined
            ? parseBoolFlag(flags['require-full-accept-robot'], false)
            : undefined,
      });
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exit(1);
      return;
    }
    if (cmd === 'verify-bundle') {
      const bundleDir = flags['bundle-dir'] || positional[0];
      const manifestPath = flags.manifest || positional[1];
      if (!bundleDir || !manifestPath) throw new Error('CLI_VERIFY_BUNDLE_MISSING_ARGS');
      let minFiles = 1;
      if (flags['min-files'] !== undefined) {
        if (!/^\d+$/.test(String(flags['min-files']).trim())) {
          throw new Error(`INVALID_MIN_FILES_FLAG:${flags['min-files']}`);
        }
        minFiles = Number.parseInt(String(flags['min-files']).trim(), 10);
      }
      const res = verifyDeliveryBundleIntegrity({
        bundleDir,
        manifestPath,
        requirePureLf: parseBoolFlag(flags['pure-lf'], false),
        minFileCount: minFiles,
      });
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exit(1);
      return;
    }
    if (cmd === 'auto-cycle') {
      const projectDir = resolveProjectDir(flags, positional);
      const taskId = resolveTaskIdFromFlags(projectDir, flags);
      if (!projectDir || !taskId || !flags.request || !flags.cmd) {
        throw new Error('CLI_AUTO_CYCLE_MISSING_ARGS');
      }
      const res = runAutonomousTaskCycle({
        projectDir,
        taskId,
        plainRequest: flags.request,
        verifyCmd: flags.cmd,
        verifyArgs: multi.arg || [],
        budget: {
          maxIterations: flags['max-iterations'] ? Number(flags['max-iterations']) : 3,
        },
        requiredPermissions: multi['require-perm'] || [],
        grantedPermissions: multi['grant-perm'] || [],
      });
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exit(1);
      return;
    }
    console.error(JSON.stringify({ ok: false, error: `UNKNOWN_COMMAND:${cmd}` }));
    process.exit(2);
  } catch (err) {
    console.error(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
    process.exit(1);
  }
}

function normalizeEntryPath(p) {
  let resolved = resolve(p);
  try { resolved = realpathSync(resolved); } catch {}
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function isMainEntry(metaUrl) {
  return Boolean(process.argv[1]) && normalizeEntryPath(process.argv[1]) === normalizeEntryPath(fileURLToPath(metaUrl));
}

if (isMainEntry(import.meta.url)) {
  runCli(process.argv.slice(2));
}
