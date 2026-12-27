import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import {
  atomicWriteJson,
  collectProjectSourceHashes as collectHashesMeta,
  inspectSafeProjectEntry,
  loadTrustedProjectExclusions,
  normalizePathForScan,
  realpathSafe,
  resolveSafePathInsideRoot,
  scrubText,
  sha256File,
  sha256Text,
} from './fs-safety.mjs';
import { patchTrustedProtectedSnapshot, writeProtectedAuditFile } from './audit-snapshot.mjs';
import { detectCliSkipFilter } from './qa-auditor.mjs';
import { spawnCommandCrossPlatform } from './shell-parse.mjs';
import { discoverCargoWorkspaceMembers } from './surface.mjs';

export const TEST_FILE_RE =
  /(?:^|\/)(?:tests?|__tests__|spec|specs)\/|(?:^|\/)test_[^/]+\.py$|\.(?:test|spec)\.[a-z0-9]+$|_test\.(?:rs|dart|go|py)$/i;
export const STRICT_TEST_ENTRY_RE =
  /(?:^|\/)test_[^/]+\.py$|\.(?:test|spec)\.(?:mjs|cjs|js|ts|jsx|tsx)$|_test\.(?:rs|dart|go|py)$/i;
export const SOURCE_CODE_EXT_RE = /\.(?:mjs|cjs|js|jsx|ts|tsx|rs|py|dart|go|java|kt|c|cpp|h|hpp|cs)$/i;

const JS_TEST_ENTRY_RE = /\.(?:test|spec)\.(?:mjs|cjs|js|ts|jsx|tsx)$/i;
const TIDY_TEMP_FILE_RE = /(?:\.(?:bak|orig|tmp|swp)$|~$)/i;
const SYNTAX_ONLY_FLAG_RE = /^(?:--check|--syntax-check|--parse-only|--dry-run|--noEmit)$/i;
const SANDBOX_ROOT_CFG_RE =
  /^(?:package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|tsconfig(?:\.[^/]+)?\.json|jsconfig\.json|Cargo\.toml|Cargo\.lock|pyproject\.toml|pubspec\.yaml|go\.mod|settings\.gradle(?:\.kts)?|build\.gradle(?:\.kts)?|\.agents\/studio-project\.json)$/i;
const JS_REGEX_PREFIX_KW = new Set([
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
const JS_CTRL_PAREN_KW = new Set(['if', 'while', 'for', 'with']);

export function collectProjectSourceHashes(projectDir, options = {}) {
  return collectHashesMeta(projectDir, options).hashes;
}

export function diffHashMaps(beforeMap, afterMap) {
  const b = beforeMap || {};
  const a = afterMap || {};
  const added = [];
  const removed = [];
  const modified = [];
  for (const k of [...new Set([...Object.keys(b), ...Object.keys(a)])].sort()) {
    if (!(k in b)) added.push(k);
    else if (!(k in a)) removed.push(k);
    else if (b[k] !== a[k]) modified.push(k);
  }
  return { added, removed, modified, drifted: [...added, ...removed, ...modified] };
}

export function captureSmallSourceContents(
  projectDir,
  fileHashes,
  { maxFileBytes = 64 * 1024, maxTotalBytes = 256 * 1024 } = {},
) {
  const root = resolve(projectDir);
  const rootReal = realpathSafe(root);
  const policy = loadTrustedProjectExclusions(root);
  const snap = {};
  let totalBytes = 0;
  for (const rel of Object.keys(fileHashes || {}).sort()) {
    const c = inspectSafeProjectEntry(root, rootReal, rel, policy.accepted);
    if (c.allowed && c.lst?.isFile() && c.lst.size <= maxFileBytes && totalBytes + c.lst.size <= maxTotalBytes) {
      try {
        snap[c.rel] = readFileSync(c.abs, 'utf8');
        totalBytes += c.lst.size;
      } catch {}
    }
  }
  return snap;
}

export function resolveStudioAuditDir(root, readOnly, auditDirOverride = '') {
  const roDir = () => join(tmpdir(), 'mengren-studio-ro-audit', sha256Text(root).slice(0, 16));
  if (auditDirOverride && String(auditDirOverride).trim()) {
    const custom = resolve(auditDirOverride);
    const rel = relative(root, custom);
    return readOnly && (!rel || (!rel.startsWith('..') && !isAbsolute(rel))) ? roDir() : custom;
  }
  return readOnly ? roDir() : join(root, '.audit');
}

export function findExistingContract(root, taskId) {
  for (const ro of [true, false]) {
    const dir = resolveStudioAuditDir(root, ro);
    const jsonPath = join(dir, `contract-${taskId}.json`);
    if (existsSync(jsonPath)) {
      try {
        return { auditDir: dir, jsonPath, contract: JSON.parse(readFileSync(jsonPath, 'utf8')) };
      } catch {}
    }
  }
  return null;
}

export function invalidateTaskVerifyPass(auditDir, taskId, code, failureKey = 'default-check', extra = {}) {
  if (!auditDir || !taskId) return;
  try {
    mkdirSync(auditDir, { recursive: true });
    const snapRoot = basename(resolve(auditDir)).toLowerCase() === '.audit' ? dirname(resolve(auditDir)) : '';
    const nowIso = new Date().toISOString();
    writeProtectedAuditFile(snapRoot, join(auditDir, `verify-latest-${taskId}.json`), {
      ok: false,
      taskId,
      code,
      failureKey,
      at: nowIso,
      ...extra,
    });
    const patch = (f, obj) => {
      const p = join(auditDir, f);
      if (!existsSync(p)) return;
      let o = {};
      try {
        o = JSON.parse(readFileSync(p, 'utf8'));
      } catch {}
      writeProtectedAuditFile(snapRoot, p, { ...o, ...obj });
    };
    patch(`verify-pass-${taskId}.json`, {
      ok: false,
      deliveryQualified: false,
      validForCurrentContract: false,
      invalidatedByLaterFailure: true,
      invalidatedCode: code,
      invalidatedFailureKey: failureKey,
      invalidatedAt: nowIso,
    });
    patch(`delivery-qualified-${taskId}.json`, {
      ok: false,
      invalidatedByLaterFailure: true,
      invalidatedCode: code,
      invalidatedAt: nowIso,
    });
  } catch {}
}

export function cleanMeaningful(s) {
  return String(s ?? '').replace(/[\s\p{P}\p{S}]+/gu, '');
}

export function buildBreakerScopeKey(root, taskId, failureKey) {
  return `${sha256Text(normalizePathForScan(realpathSafe(root))).slice(0, 16)}::${String(taskId || '').trim()}::${String(failureKey || 'default-check').trim()}`;
}

export function copyProjectToIsolatedSandbox(srcRoot, dstRoot) {
  const root = resolve(srcRoot);
  const rootReal = realpathSafe(root);
  const policy = loadTrustedProjectExclusions(root);
  const walk = (sDir, dDir) => {
    mkdirSync(dDir, { recursive: true });
    for (const ent of readdirSync(sDir).sort()) {
      const c = inspectSafeProjectEntry(
        root,
        rootReal,
        relative(root, join(sDir, ent)).replace(/\\/g, '/'),
        policy.accepted,
      );
      if (!c.allowed) continue;
      if (c.lst.isDirectory()) walk(c.abs, join(dDir, ent));
      else if (c.lst.isFile()) copyFileSync(c.abs, join(dDir, ent));
    }
  };
  walk(root, dstRoot);
}

export function checkCommentHygiene(projectDir) {
  const root = resolve(projectDir);
  const issues = [];
  const hashes = collectProjectSourceHashes(root);
  const suppressRe = new RegExp(
    `(?:@ts-${'ignore'}|@ts-${'nocheck'}|eslint-${'disable'}(?!-next-line\\s+\\S)|TO${'DO'}\\s*\\(\\s*hack\\s*\\)|FIX${'ME'}\\b)`,
    'i',
  );
  const codeLineRe =
    /^(?:const|let|var|function|return|if\s*\(|for\s*\(|while\s*\(|import\s+|export\s+|fn\s+|pub\s+fn\s+|struct\s+|impl\s+)/;
  for (const rel of Object.keys(hashes)) {
    if (TIDY_TEMP_FILE_RE.test(rel)) {
      issues.push(`${rel} 存在未清理的临时/备份文件`);
      continue;
    }
    if (!SOURCE_CODE_EXT_RE.test(rel) || TEST_FILE_RE.test(rel)) continue;
    let codeRun = 0;
    readFileSync(join(root, rel), 'utf8')
      .split(/\r?\n/)
      .forEach((line, idx) => {
        const t = line.trim();
        if (/\/\/\s*[-=]{5,}|\/\*\s*[-=]{5,}/.test(line)) issues.push(`${rel}:${idx + 1} 存在装饰横线杂草注释`);
        if (/\bdebugger\s*;/.test(t)) issues.push(`${rel}:${idx + 1} 存在未清理的 debugger 断点`);
        if (suppressRe.test(line)) issues.push(`${rel}:${idx + 1} 存在未清理的压制或临时缺陷标记`);
        if (/^\s*\/\/\s*20\d{2}-\d{2}-\d{2}\b/.test(line)) issues.push(`${rel}:${idx + 1} 存在历史日期日记式杂草注释`);
        if (t.startsWith('//') && codeLineRe.test(t.slice(2).trim())) {
          if (++codeRun === 3) issues.push(`${rel}:${idx + 1} 存在连续注释掉的死代码块`);
        } else codeRun = 0;
      });
  }
  return { ok: !issues.length, issues, fileHashes: hashes };
}

function isRustUnitTestSource(absPath) {
  if (!absPath || !/\.rs$/i.test(absPath) || !existsSync(absPath)) return false;
  try {
    return /#\[\s*(?:tokio::)?test\b|#\[\s*cfg\s*\(\s*test\s*\)\s*\]|#\[\s*(?:rstest|test_case)\b/.test(
      readFileSync(absPath, 'utf8'),
    );
  } catch {
    return false;
  }
}

export function isAcceptedRegressionTestFile(root, relPath) {
  const n = String(relPath || '').replace(/\\/g, '/');
  return (
    TEST_FILE_RE.test(n) || STRICT_TEST_ENTRY_RE.test(n) || (/\.rs$/i.test(n) && isRustUnitTestSource(join(root, n)))
  );
}

export function extractReferencedTestRelPaths(root, args, cmd = '') {
  const out = [];
  const argArr = Array.isArray(args) ? args : [];
  const hasNodeTest = argArr.some((x) => {
    const s = String(x || '').trim();
    return s === '--test' || s.startsWith('--test=');
  });
  const isCargoTest = /^cargo(?:\.exe)?$/i.test(basename(String(cmd || ''))) && argArr.some((a) => a.trim() === 'test');
  for (const arg of argArr) {
    const s = String(arg || '').trim();
    if (!s || s.startsWith('-')) continue;
    const raw = isAbsolute(s) ? relative(root, s).replace(/\\/g, '/') : s.replace(/\\/g, '/').replace(/^\.\//, '');
    for (const c of !raw.startsWith('app/') && !isAbsolute(s) ? [raw, `app/${raw}`] : [raw]) {
      const full = join(root, c);
      if (
        !c.startsWith('..') &&
        existsSync(full) &&
        statSync(full).isFile() &&
        (TEST_FILE_RE.test(c) || STRICT_TEST_ENTRY_RE.test(c) || (hasNodeTest && SOURCE_CODE_EXT_RE.test(c)))
      ) {
        out.push(c);
        break;
      }
    }
  }
  if (isCargoTest && !out.length) {
    const policy = loadTrustedProjectExclusions(root);
    const rootReal = realpathSafe(root);
    const pkgF = [];
    let manifestRel = 'Cargo.toml';
    const normM = (r) =>
      isAbsolute(r) ? relative(root, r).replace(/\\/g, '/') : r.replace(/\\/g, '/').replace(/^\.\//, '');
    for (let i = 0; i < argArr.length; i++) {
      const t = String(argArr[i] || '').trim();
      if ((t === '-p' || t === '--package') && argArr[i + 1]) pkgF.push(String(argArr[++i]).trim());
      else if (t.startsWith('--package=')) pkgF.push(t.slice(10).trim());
      else if (t === '--manifest-path' && argArr[i + 1]) manifestRel = normM(String(argArr[++i]).trim());
      else if (t.startsWith('--manifest-path=')) manifestRel = normM(t.slice(16).trim());
    }
    const ws = discoverCargoWorkspaceMembers(root, manifestRel);
    const dirs =
      ws.isWorkspace && ws.members.length
        ? pkgF.length
          ? [
              ...ws.members.filter((m) => pkgF.includes(m.name) || pkgF.includes(m.relDir)).map((m) => m.relDir),
              ...(ws.rootPackageName && pkgF.includes(ws.rootPackageName) ? [ws.workspaceDirRel] : []),
            ]
          : [...ws.members.map((m) => m.relDir), ws.workspaceDirRel]
        : [dirname(manifestRel) === '.' ? '' : dirname(manifestRel).replace(/\\/g, '/')];
    const walkRs = (dAbs, reqM) => {
      if (!existsSync(dAbs)) return;
      let ents = [];
      try {
        ents = readdirSync(dAbs, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
      } catch {
        return;
      }
      for (const e of ents) {
        const full = join(dAbs, e.name);
        if (e.isDirectory()) {
          if (!/^(?:target|\.git|node_modules|\.audit)$/i.test(e.name)) walkRs(full, reqM);
        } else if (e.isFile() && /\.rs$/i.test(e.name) && (!reqM || isRustUnitTestSource(full))) {
          const chk = inspectSafeProjectEntry(
            root,
            rootReal,
            relative(root, full).replace(/\\/g, '/'),
            policy.accepted,
          );
          if (chk.allowed && chk.lst?.isFile()) out.push(chk.rel);
        }
      }
    };
    for (const d of [...new Set(dirs)]) {
      const b = d ? join(root, d) : root;
      walkRs(join(b, 'tests'), false);
      walkRs(join(b, 'src'), true);
    }
  }
  return [...new Set(out)];
}

function scanJsLexical(code, stripStr) {
  const s = String(code || '');
  const len = s.length;
  let out = '';
  let i = 0;
  let inTpl = false;
  let canRe = true;
  let afterDot = false;
  let prevCtrl = false;
  const tplB = [];
  const parC = [];
  const isLet = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const isId0 = (c) => isLet(c) || c === 95 || c === 36 || c > 127;
  const isId = (c) => isId0(c) || (c >= 48 && c <= 57);
  if (s.startsWith('#!')) {
    while (i < len && s[i] !== '\n') i++;
    if (i < len) {
      out += '\n';
      i++;
    }
  }
  for (; i < len; i++) {
    const ch = s[i];
    const nx = s[i + 1];
    if (inTpl) {
      if (ch === '\\' && i + 1 < len) {
        if (!stripStr) out += ch + nx;
        i++;
        continue;
      }
      if (ch === '`') {
        out += ch;
        inTpl = false;
        canRe = false;
        afterDot = false;
        prevCtrl = false;
        continue;
      }
      if (ch === '$' && nx === '{') {
        out += '${';
        tplB.push(0);
        inTpl = false;
        canRe = true;
        afterDot = false;
        prevCtrl = false;
        i++;
        continue;
      }
      if (!stripStr) out += ch;
      continue;
    }
    if (/\s|\uFEFF/.test(ch)) {
      out += ch;
      continue;
    }
    if (ch === '/' && nx === '/') {
      i += 2;
      while (i < len && s[i] !== '\n') i++;
      if (i < len) out += '\n';
      continue;
    }
    if (ch === '/' && nx === '*') {
      i += 2;
      while (i < len && !(s[i] === '*' && s[i + 1] === '/')) i++;
      if (i < len) i++;
      out += ' ';
      continue;
    }
    if (ch === "'" || ch === '"') {
      out += ch;
      i++;
      while (i < len) {
        if (s[i] === '\\' && i + 1 < len) {
          if (!stripStr) out += s[i] + s[i + 1];
          i += 2;
          continue;
        }
        if (s[i] === ch) {
          out += ch;
          break;
        }
        if (!stripStr) out += s[i];
        i++;
      }
      canRe = false;
      afterDot = false;
      prevCtrl = false;
      continue;
    }
    if (ch === '`') {
      out += ch;
      inTpl = true;
      continue;
    }
    if (ch === '/' && canRe) {
      let j = i + 1;
      let cls = false;
      let ok = false;
      while (j < len && s[j] !== '\n' && s[j] !== '\r') {
        if (s[j] === '\\') {
          if (j + 1 >= len || s[j + 1] === '\n' || s[j + 1] === '\r') break;
          j += 2;
          continue;
        }
        if (cls) {
          if (s[j] === ']') cls = false;
          j++;
          continue;
        }
        if (s[j] === '[') {
          cls = true;
          j++;
          continue;
        }
        if (s[j] === '/') {
          j++;
          while (j < len && isLet(s.charCodeAt(j))) j++;
          ok = true;
          break;
        }
        j++;
      }
      if (ok) {
        out += stripStr ? '/(?:)/' : s.slice(i, j);
        i = j - 1;
        canRe = false;
        afterDot = false;
        prevCtrl = false;
        continue;
      }
    }
    if (ch === '{') {
      if (tplB.length) tplB[tplB.length - 1]++;
      out += ch;
      canRe = true;
      afterDot = false;
      prevCtrl = false;
      continue;
    }
    if (ch === '}') {
      if (tplB.length) {
        if (tplB[tplB.length - 1] === 0) {
          tplB.pop();
          out += ch;
          inTpl = true;
          continue;
        }
        tplB[tplB.length - 1]--;
      }
      out += ch;
      canRe = true;
      afterDot = false;
      prevCtrl = false;
      continue;
    }
    if (ch === '(') {
      parC.push(prevCtrl);
      out += ch;
      canRe = true;
      afterDot = false;
      prevCtrl = false;
      continue;
    }
    if (ch === ')') {
      out += ch;
      canRe = parC.length ? parC.pop() : false;
      afterDot = false;
      prevCtrl = false;
      continue;
    }
    if (ch === '.') {
      out += ch;
      canRe = false;
      afterDot = true;
      prevCtrl = false;
      continue;
    }
    const cp = s.charCodeAt(i);
    if (isId0(cp) || (cp >= 48 && cp <= 57)) {
      let j = i + 1;
      while (j < len && isId(s.charCodeAt(j))) j++;
      const w = s.slice(i, j);
      out += w;
      i = j - 1;
      canRe = isId0(cp) && !afterDot && JS_REGEX_PREFIX_KW.has(w);
      prevCtrl = isId0(cp) && !afterDot && (JS_CTRL_PAREN_KW.has(w) || (prevCtrl && w === 'await'));
      afterDot = false;
      continue;
    }
    out += ch;
    canRe = ch !== ']';
    afterDot = false;
    prevCtrl = false;
  }
  return out;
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
  const rules = [];
  for (const e of Array.isArray(doc?.allowedIgnoredTests) ? doc.allowedIgnoredTests : []) {
    let pattern = '';
    let reason = '';
    let match = 'exact';
    if (typeof e === 'string') pattern = e.trim();
    else if (e && typeof e === 'object' && !Array.isArray(e)) {
      pattern = typeof e.pattern === 'string' ? e.pattern.trim() : '';
      reason = typeof e.reason === 'string' ? e.reason.trim() : '';
      if (e.match !== undefined) {
        const m = String(e.match).trim().toLowerCase();
        if (!['exact', 'suffix', 'prefix'].includes(m)) continue;
        match = m;
      }
    } else continue;
    if (pattern.length >= 4 && !pattern.includes('*')) rules.push({ pattern, reason, match });
  }
  return rules;
}

export function matchesAllowedIgnoredTest(caseName, rules, { isStaticFnName = false } = {}) {
  const name = String(caseName || '').trim();
  if (!name || !Array.isArray(rules) || !rules.length) return false;
  const leaf = name.includes('::') ? name.slice(name.lastIndexOf('::') + 2) : name;
  return rules.some((r) => {
    if (!r || typeof r.pattern !== 'string' || r.pattern.length < 4 || r.pattern.includes('*')) return false;
    const p = r.pattern;
    const pl = p.includes('::') ? p.slice(p.lastIndexOf('::') + 2) : p;
    const m = r.match || 'exact';
    if (m === 'exact')
      return name === p || name.endsWith(`::${p}`) || (isStaticFnName && p.includes('::') && pl === name);
    if (m === 'suffix')
      return name.endsWith(p) || leaf.endsWith(p) || (isStaticFnName && p.includes('::') && name.endsWith(pl));
    return (
      m === 'prefix' &&
      (name.startsWith(p) || leaf.startsWith(p) || (isStaticFnName && p.includes('::') && name.startsWith(pl)))
    );
  });
}

export function scanTestFileSourceMarkers(absPath) {
  if (!absPath || !existsSync(absPath))
    return { hasSkipOrTodoMarker: false, declaredCases: [], ignoredCases: [], unattributedIgnoreCount: 0 };
  const content = readFileSync(absPath, 'utf8');
  const lower = absPath.toLowerCase();
  if (lower.endsWith('.py')) {
    const nc = content
      .split(/\r?\n/)
      .filter((l) => !/^\s*#/.test(l))
      .join('\n');
    return {
      hasSkipOrTodoMarker:
        /@\s*(?:unittest\s*\.\s*skip(?:If|Unless)?|pytest\s*\.\s*mark\s*\.\s*(?:skip(?:if)?|xfail))\b|\b(?:self\s*\.\s*skipTest|pytest\s*\.\s*(?:skip|xfail))\s*\(/.test(
          nc,
        ),
      declaredCases: [
        ...new Set([...nc.matchAll(/^\s*(?:async\s+)?def\s+(test_[A-Za-z0-9_]+)\s*\(/gm)].map((m) => m[1])),
      ],
      ignoredCases: [],
      unattributedIgnoreCount: 0,
    };
  }
  if (lower.endsWith('.rs')) {
    const nc = content
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .split(/\r?\n/)
      .filter((l) => !/^\s*\/\//.test(l))
      .join('\n');
    const ignoredCases = [];
    let unattributedIgnoreCount = 0;
    for (const im of nc.matchAll(/#\[\s*ignore(?:\s*\]|\s*(?:=|\()[^\]]*\])/g)) {
      const fnM =
        /^\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(
          nc.slice(im.index + im[0].length),
        );
      if (fnM?.[1]) ignoredCases.push(fnM[1]);
      else unattributedIgnoreCount++;
    }
    const declaredCases = [
      ...new Set(
        [
          ...nc.matchAll(
            /#\[\s*(?:(?:tokio::)?test|rstest|test_case)\b[^\]]*\]\s*(?:(?:#\[[^\]]*\]\s*)*)(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/gm,
          ),
        ].map((m) => m[1]),
      ),
    ];
    return {
      hasSkipOrTodoMarker: ignoredCases.length > 0 || unattributedIgnoreCount > 0,
      declaredCases,
      ignoredCases: [...new Set(ignoredCases)],
      unattributedIgnoreCount,
    };
  }
  if (lower.endsWith('.dart')) {
    const nc = content
      .split(/\r?\n/)
      .filter((l) => !/^\s*\/\//.test(l))
      .join('\n');
    return {
      hasSkipOrTodoMarker: /\bskip\s*:\s*(?!false\b)(?:true|['"`])/i.test(nc),
      declaredCases: [
        ...new Set(
          [...nc.matchAll(/\b(?:test|testWidgets)\s*\(\s*(['"`])((?:\\.|(?!\1).)+)\1/g)]
            .map((m) => m[2].trim())
            .filter(Boolean),
        ),
      ],
      ignoredCases: [],
      unattributedIgnoreCount: 0,
    };
  }
  const noStr = scanJsLexical(content, true);
  const hasSkip =
    /\b(?:test|it|describe)\s*\.\s*(?:skip|todo)\s*\(/.test(noStr) ||
    /\{\s*(?:skip|todo)\s*:\s*(?:true|['"`])/i.test(noStr);
  const declaredCases = [
    ...new Set(
      [
        ...scanJsLexical(content, false).matchAll(
          /\b(?:test|it)\s*(?:\.\s*(?:skip|todo|only))?\s*\(\s*(['"`])((?:\\.|(?!\1).)+)\1/g,
        ),
      ]
        .map((m) => String(m[2] || '').trim())
        .filter(Boolean),
    ),
  ];
  return { hasSkipOrTodoMarker: hasSkip, declaredCases, ignoredCases: [], unattributedIgnoreCount: 0 };
}

export function detectCommandSemantics(cmd, argList) {
  const baseCmd = basename(String(cmd || '')).toLowerCase();
  const isNode = /^node(?:\.exe)?$/i.test(baseCmd);
  const isPy = /^(?:python(?:\d+(?:\.\d+)?)?|py)(?:\.exe)?$/i.test(baseCmd);
  const isCargo = /^cargo(?:\.exe)?$/i.test(baseCmd);
  const isFl = /^(?:flutter|dart)(?:\.exe|\.bat|\.cmd)?$/i.test(baseCmd);
  const isSh = /^(?:powershell|pwsh|cmd|bash|sh)(?:\.exe)?$/i.test(baseCmd);
  const joined = argList.join(' ');
  const mIdx = argList.findIndex((a) => a.trim() === '-m');
  const pyMod = mIdx >= 0 && argList[mIdx + 1] ? argList[mIdx + 1].trim().toLowerCase() : '';
  const isReadOnlyText =
    /^(?:cat|type|head|tail|more|less|grep|rg|findstr|get-content|select-string)(?:\.exe)?$/i.test(baseCmd) ||
    (isSh &&
      /\b(?:get-content|select-string|readfilesync|test-path|type|cat|head|tail|findstr)\b/i.test(joined) &&
      !/\b(?:pytest|unittest|cargo\s+test|flutter(?:\.ps1|\.bat)?\s+test|dart\s+test|--test)\b/i.test(joined));
  const isSyntaxFlag =
    argList.some((a) => SYNTAX_ONLY_FLAG_RE.test(a.trim())) ||
    (isNode && argList.some((a) => a.trim() === '-c')) ||
    (isPy && /^(?:py_compile|compileall|ast)$/.test(pyMod)) ||
    (/^tsc(?:\.cmd|\.exe)?$/i.test(baseCmd) && argList.some((a) => a.trim() === '--noEmit')) ||
    (isCargo &&
      argList.some((a) => /^(?:check|clippy|metadata)$/i.test(a.trim())) &&
      !argList.some((a) => a.trim() === 'test')) ||
    ((isFl || /flutter\.ps1/i.test(joined)) &&
      argList.some((a) => a.trim() === 'analyze') &&
      !argList.some((a) => a.trim() === 'test'));
  const isSyntaxOnly = Boolean(isSyntaxFlag || isReadOnlyText);
  let runnerKind = 'none';
  if (!isSyntaxOnly) {
    if (isCargo && argList.some((a) => a.trim() === 'test')) runnerKind = 'cargo';
    else if (
      ((isFl || /flutter(?:\.ps1|\.bat|\.cmd)?/i.test(joined)) && argList.some((a) => a.trim() === 'test')) ||
      argList.some((a) => /_test\.dart$/i.test(a.replace(/\\/g, '/')))
    )
      runnerKind = 'flutter';
    else if (
      /^pytest(?:\.exe|\.cmd)?$/i.test(baseCmd) ||
      (isPy && (pyMod === 'pytest' || argList.some((a) => /(?:^|[\\/])pytest(?:\.py)?$/i.test(a))))
    )
      runnerKind = 'pytest';
    else if (isPy && pyMod === 'unittest') runnerKind = 'unittest';
    else if (
      argList.some(
        (a) => a === '--test' || a.startsWith('--test=') || a === 'test' || /^test:[a-z0-9:_-]+$/i.test(a),
      ) ||
      /\b(?:npm|pnpm|yarn)(?:\.cmd)?\s+(?:run\s+)?test(?::[a-z0-9:_-]+)?\b/i.test(joined) ||
      /^(?:vitest|jest)(?:\.exe|\.cmd)?$/i.test(baseCmd) ||
      argList.some((a) => JS_TEST_ENTRY_RE.test(a.replace(/\\/g, '/')))
    )
      runnerKind = 'node';
  }
  return {
    baseCmd,
    isSyntaxOnly,
    isReadOnlyTextInspection: isReadOnlyText,
    runnerKind,
    isTestRunner: runnerKind !== 'none',
  };
}

export function parseTestRunnerOutput({ cmd, args = [], stdout = '', stderr = '', exitCode = 0 }) {
  const argList = (Array.isArray(args) ? args : []).map((a) => String(a ?? ''));
  const cleanText = `${stdout || ''}\n${stderr || ''}`.replace(/\x1B\[[0-9;]*[A-Za-z]/g, '');
  const lines = cleanText.split(/\r?\n/);
  const sem = detectCommandSemantics(cmd, argList);
  let { runnerKind, isTestRunner } = sem;
  if (!sem.isSyntaxOnly && (runnerKind === 'none' || runnerKind === 'node')) {
    if (/^\d{2}:\d{2}\s+\+\d+(?:\s+~\d+)?(?:\s+-\d+)?:\s*/m.test(cleanText)) {
      runnerKind = 'flutter';
      isTestRunner = true;
    } else if (/^test result:\s*(?:ok|FAILED)\.\s+\d+\s+passed;/im.test(cleanText)) {
      runnerKind = 'cargo';
      isTestRunner = true;
    } else if (
      /\bcollected\s+\d+\s+items?\b/i.test(cleanText) ||
      /^[^\s]+::[^\s]+\s+(?:PASSED|FAILED|SKIPPED|ERROR)\b/m.test(cleanText)
    ) {
      runnerKind = 'pytest';
      isTestRunner = true;
    } else if (
      runnerKind === 'none' &&
      ((/^(?:#|ℹ)\s+tests\s+\d+\b/im.test(cleanText) && /^(?:#|ℹ)\s+pass\s+\d+\b/im.test(cleanText)) ||
        /^\s*Tests(?::|\s{2,}).*\b\d+\s+passed\b/im.test(cleanText))
    ) {
      runnerKind = 'node';
      isTestRunner = true;
    }
  }
  const passedCases = [];
  const failedCases = [];
  const skippedCases = [];
  const todoCases = [];
  const finish = (d) => ({
    isSyntaxOnly: sem.isSyntaxOnly,
    isReadOnlyTextInspection: sem.isReadOnlyTextInspection,
    runnerKind,
    isTestRunner,
    exitCode,
    discoveredCount: d.discoveredCount || 0,
    realPassedCount: d.realPassedCount || 0,
    failCount: d.failCount || 0,
    skipCount: d.skipCount || 0,
    todoCount: d.todoCount || 0,
    cancelledCount: d.cancelledCount || 0,
    passedCases: [...new Set(passedCases)],
    failedCases: [...new Set(failedCases)],
    skippedCases: [...new Set(skippedCases)],
    todoCases: [...new Set(todoCases)],
  });

  if (runnerKind === 'cargo') {
    for (const raw of lines) {
      const m = /^test\s+(.+?)\s+\.\.\.\s+(ok|FAILED|ignored)\b/.exec(raw.trim());
      if (m) (m[2] === 'ok' ? passedCases : m[2] === 'FAILED' ? failedCases : skippedCases).push(m[1].trim());
    }
    let disc = 0;
    let hasSum = false;
    let sp = 0;
    let sf = 0;
    let si = 0;
    for (const m of cleanText.matchAll(/^running\s+(\d+)\s+tests?\b/gim)) disc += Number.parseInt(m[1], 10) || 0;
    for (const m of cleanText.matchAll(
      /^test result:\s*(?:ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;/gim,
    )) {
      hasSum = true;
      sp += Number.parseInt(m[1], 10) || 0;
      sf += Number.parseInt(m[2], 10) || 0;
      si += Number.parseInt(m[3], 10) || 0;
    }
    const rp = hasSum ? sp : passedCases.length;
    const fc = Math.max(sf, failedCases.length);
    const sc = Math.max(si, skippedCases.length);
    return finish({ discoveredCount: Math.max(disc, rp + fc + sc), realPassedCount: rp, failCount: fc, skipCount: sc });
  }
  if (runnerKind === 'flutter') {
    const byId = new Map();
    let jsonCnt = 0;
    for (const raw of lines) {
      const t = raw.trim();
      if (!t.startsWith('{') || !t.endsWith('}')) continue;
      try {
        const ev = JSON.parse(t);
        if (!ev?.type) continue;
        jsonCnt++;
        if (ev.type === 'testStart' && typeof ev.test?.id === 'number') {
          const n = String(ev.test.name || '').trim();
          if (n && !/^(?:loading\s+|\((?:setUpAll|tearDownAll)\)$)/i.test(n)) byId.set(ev.test.id, n);
        } else if (ev.type === 'testDone' && typeof ev.testID === 'number' && !ev.hidden && byId.has(ev.testID))
          (ev.skipped ? skippedCases : ev.result === 'success' ? passedCases : failedCases).push(byId.get(ev.testID));
      } catch {}
    }
    if (jsonCnt > 0)
      return finish({
        discoveredCount: passedCases.length + failedCases.length + skippedCases.length,
        realPassedCount: passedCases.length,
        failCount: failedCases.length,
        skipCount: skippedCases.length,
      });
    let pp = 0;
    let ps = 0;
    let pf = 0;
    let mp = 0;
    let ms = 0;
    let mf = 0;
    let act = '';
    const isM = (m) =>
      !m ||
      /^(?:(?:loading|compiling)\s+|\((?:setUpAll|tearDownAll)\)$|All tests passed!|Some tests failed\.|No tests ran\.?$)/i.test(
        m,
      );
    for (const raw of lines) {
      const m = /^\d{2}:\d{2}\s+\+(\d+)(?:\s+~(\d+))?(?:\s+-(\d+))?:\s*(.*)$/.exec(raw.trim());
      if (!m) continue;
      const p = +m[1] || 0;
      const s = +(m[2] || 0);
      const f = +(m[3] || 0);
      const msg = String(m[4] || '').trim();
      const isE = /\[E\]\s*$/.test(msg);
      const isS = /\(skipped\)\s*$/i.test(msg);
      const cl = msg.replace(/\s*(?:\[E\]|\(skipped\))\s*$/i, '').trim();
      if (p > pp && act) {
        passedCases.push(act);
        act = '';
      }
      if (s > ps || isS) {
        const t = isS && !isM(cl) ? cl : act;
        if (t) skippedCases.push(t);
        if (t === act) act = '';
      }
      if (f > pf || isE) {
        const t = isE && !isM(cl) ? cl : act;
        if (t) failedCases.push(t);
        if (t === act) act = '';
      }
      pp = p;
      ps = s;
      pf = f;
      mp = Math.max(mp, p);
      ms = Math.max(ms, s);
      mf = Math.max(mf, f);
      if (!isE && !isS && !isM(cl)) act = cl;
    }
    const rp = Math.max(mp, passedCases.length);
    const sc = Math.max(ms, skippedCases.length);
    const fc = Math.max(mf, failedCases.length);
    return finish({ discoveredCount: rp + sc + fc, realPassedCount: rp, failCount: fc, skipCount: sc });
  }
  if (runnerKind === 'pytest') {
    for (const raw of lines) {
      const l = raw.trim();
      const m1 = /^([^\s]+::[^\s]+)\s+(PASSED|FAILED|SKIPPED|XFAIL|XPASS|ERROR)\b/.exec(l);
      const m2 = !m1 && /^(PASSED|FAILED|SKIPPED|XFAIL|XPASS|ERROR)\s+([^\s]+::[^\s]+)(?:\s+-.*)?$/.exec(l);
      const n = m1 ? m1[1].trim() : m2 ? m2[2].trim() : '';
      const st = m1 ? m1[2] : m2 ? m2[1] : '';
      if (n)
        (st === 'PASSED' || st === 'XPASS'
          ? passedCases
          : st === 'FAILED' || st === 'ERROR'
            ? failedCases
            : st === 'SKIPPED'
              ? skippedCases
              : todoCases
        ).push(n);
    }
    const sl =
      [...lines]
        .reverse()
        .find(
          (l) =>
            /\bin\s+\d+(?:\.\d+)?s\b/i.test(l) &&
            /\b(?:passed|failed|skipped|errors?|xfailed|xpassed|no tests ran)\b/i.test(l),
        ) || '';
    const cnt = (re) => {
      const m = re.exec(sl);
      return m ? Number.parseInt(m[1], 10) : null;
    };
    const rp =
      /\bno tests ran\b/i.test(sl) || /\bcollected\s+0\s+items\b/i.test(cleanText)
        ? 0
        : (cnt(/\b(\d+)\s+passed\b/i) ?? passedCases.length);
    const fc = Math.max((cnt(/\b(\d+)\s+failed\b/i) ?? 0) + (cnt(/\b(\d+)\s+errors?\b/i) ?? 0), failedCases.length);
    const sc = Math.max(cnt(/\b(\d+)\s+skipped\b/i) ?? 0, skippedCases.length);
    const tc = Math.max(cnt(/\b(\d+)\s+xfailed\b/i) ?? 0, todoCases.length);
    const col = /\bcollected\s+(\d+)\s+items?\b/i.exec(cleanText);
    return finish({
      discoveredCount: Math.max(col ? +col[1] : 0, rp + fc + sc + tc),
      realPassedCount: rp,
      failCount: fc,
      skipCount: sc,
      todoCount: tc,
    });
  }
  if (runnerKind === 'unittest') {
    let pend = '';
    const pushSt = (n, sr) => {
      const st = sr.toLowerCase();
      (st === 'ok'
        ? passedCases
        : st === 'fail' || st === 'error' || st === 'unexpected success'
          ? failedCases
          : st.startsWith('skipped')
            ? skippedCases
            : todoCases
      ).push(n);
    };
    for (const raw of lines) {
      const l = raw.trim();
      if (!l) continue;
      const vM =
        /^([A-Za-z0-9_.-]+(?:\s+\([^)]+\))?)\s+\.\.\.\s+(ok|FAIL|ERROR|skipped\b.*|expected failure|unexpected success)\s*$/i.exec(
          l,
        );
      if (vM) {
        pushSt(vM[1].trim(), vM[2]);
        pend = '';
        continue;
      }
      const hM = /^([A-Za-z0-9_.-]+\s+\([A-Za-z0-9_.]+\))$/.exec(l);
      if (hM) {
        pend = hM[1].trim();
        continue;
      }
      if (pend) {
        const dM = /\.\.\.\s+(ok|FAIL|ERROR|skipped\b.*|expected failure|unexpected success)\s*$/i.exec(l);
        if (dM) pushSt(pend, dM[1]);
        pend = '';
        continue;
      }
      const tbM = /^(?:FAIL|ERROR):\s+([A-Za-z0-9_.-]+(?:\s+\([^)]+\))?)\s*$/.exec(l);
      if (tbM) failedCases.push(tbM[1].trim());
    }
    let ran = 0;
    for (const m of cleanText.matchAll(/^Ran\s+(\d+)\s+tests?\s+in\s+[\d.]+s/gim)) ran = +m[1] || 0;
    const det = (s, k) => {
      const m = s && new RegExp(`\\b${k}\\s*=\\s*(\\d+)`, 'i').exec(s);
      return m ? +m[1] : 0;
    };
    const okM = /^OK(?:\s*\(([^)]+)\))?\s*$/im.exec(cleanText);
    const failM = /^FAILED\s*\(([^)]+)\)\s*$/im.exec(cleanText);
    let sc = skippedCases.length;
    let tc = todoCases.length;
    let fc = failedCases.length;
    let rp = passedCases.length;
    if (/^NO TESTS RAN\b/im.test(cleanText) || ran === 0) rp = 0;
    else if (okM) {
      sc = Math.max(sc, det(okM[1], 'skipped'));
      tc = Math.max(tc, det(okM[1], 'expected failures'));
      rp = Math.max(0, ran - sc - tc);
    } else if (failM) {
      fc = Math.max(fc, det(failM[1], 'failures') + det(failM[1], 'errors') + det(failM[1], 'unexpected successes'));
      sc = Math.max(sc, det(failM[1], 'skipped'));
      tc = Math.max(tc, det(failM[1], 'expected failures'));
      rp = Math.max(0, ran - fc - sc - tc);
    }
    return finish({ discoveredCount: ran, realPassedCount: rp, failCount: fc, skipCount: sc, todoCount: tc });
  }
  const stripD = (r) =>
    String(r ?? '')
      .replace(/\s*(?:\(\s*[0-9.]+\s*m?s\s*\)|[0-9.]+\s*m?s)\s*$/i, '')
      .trim();
  for (const raw of lines) {
    const l = raw.trim();
    if (!l) continue;
    if (/#\s*(SKIP|TODO)\b/i.test(l)) {
      const n = stripD(
        l
          .replace(/^(?:ok|not ok)\s+\d+\s*-\s*/i, '')
          .replace(/^[﹣\-•*ℹ✔✖✓×✕]\s*/u, '')
          .replace(/#\s*(?:SKIP|TODO).*$/i, ''),
      );
      if (n) (/#\s*SKIP\b/i.test(l) ? skippedCases : todoCases).push(n);
      continue;
    }
    const okM = /^ok\s+\d+\s*-\s*(.+)$/i.exec(l) || /^[✔✓]\s+(.+)$/u.exec(l);
    if (okM) {
      const n = stripD(okM[1]);
      const bare = n.replace(/\s*\(\d+\)\s*$/, '').replace(/\\/g, '/');
      if (n && !STRICT_TEST_ENTRY_RE.test(bare)) passedCases.push(n);
      continue;
    }
    const badM = /^not ok\s+\d+\s*-\s*(.+)$/i.exec(l) || /^[✖×✕]\s+(.+)$/u.exec(l);
    if (badM) {
      const n = stripD(badM[1]);
      const bare = n.replace(/\s*\(\d+\)\s*$/, '').replace(/\\/g, '/');
      if (n && !/^failing tests:?$/i.test(n) && !STRICT_TEST_ENTRY_RE.test(bare)) failedCases.push(n);
    }
  }
  const lc = (re) => {
    let v = null;
    for (const m of cleanText.matchAll(re)) v = +m[1];
    return Number.isFinite(v) ? v : null;
  };
  let vjPass = null;
  let vjFail = null;
  let vjSkip = null;
  let vjTodo = null;
  let vjTotal = null;
  for (const raw of lines) {
    const m = /^\s*Tests(?::\s*|\s{2,})(.+)$/i.exec(raw);
    if (!m) continue;
    const body = m[1];
    const pm = /\b(\d+)\s+passed\b/i.exec(body);
    if (pm) vjPass = +pm[1];
    const fm = /\b(\d+)\s+failed\b/i.exec(body);
    if (fm) vjFail = +fm[1];
    const sm = /\b(\d+)\s+skipped\b/i.exec(body);
    if (sm) vjSkip = +sm[1];
    const tm = /\b(\d+)\s+todo\b/i.exec(body);
    if (tm) vjTodo = +tm[1];
    const totM = /\((\d+)\)\s*$/.exec(body) || /\b(\d+)\s+total\b/i.exec(body);
    if (totM) vjTotal = +totM[1];
  }
  const realPass = vjPass ?? lc(/(?:^|\s|#|ℹ)\s*pass(?:ed)?\s+(\d+)\b/gim) ?? passedCases.length;
  const failCnt = Math.max(vjFail ?? lc(/(?:^|\s|#|ℹ)\s*fail(?:ed)?\s+(\d+)\b/gim) ?? 0, failedCases.length);
  const skipCnt = Math.max(vjSkip ?? lc(/(?:^|\s|#|ℹ)\s*skip(?:ped)?\s+(\d+)\b/gim) ?? 0, skippedCases.length);
  const todoCnt = Math.max(vjTodo ?? lc(/(?:^|\s|#|ℹ)\s*todo\s+(\d+)\b/gim) ?? 0, todoCases.length);
  const discCnt = vjTotal ?? lc(/(?:^|\s|#|ℹ)\s*tests\s+(\d+)\b/gim) ?? realPass + failCnt + skipCnt + todoCnt;
  return finish({
    discoveredCount: discCnt,
    realPassedCount: realPass,
    failCount: failCnt,
    skipCount: skipCnt,
    todoCount: todoCnt,
    cancelledCount: lc(/(?:^|\s|#|ℹ)\s*cancelled\s+(\d+)\b/gim) ?? 0,
  });
}

export function hasMatchedCaseIdentity(requiredCase, passedCases) {
  const list = Array.isArray(passedCases) ? passedCases : [...(passedCases || [])];
  if (list.includes(requiredCase)) return true;
  const parse = (raw) => {
    const s = String(raw || '').trim();
    const u = /^([A-Za-z0-9_]+)\s+\(([^)]+)\)$/.exec(s);
    if (u) {
      const p = u[2].split('.').filter(Boolean);
      return {
        exact: s,
        cls: (p.length >= 2 && p[p.length - 1] === u[1] ? p[p.length - 2] : p[p.length - 1]) || '',
        method: u[1],
      };
    }
    if (s.includes('::')) {
      const p = s.split('::').filter(Boolean);
      return { exact: s, cls: p.length >= 3 ? p[p.length - 2] : '', method: p[p.length - 1] || '' };
    }
    return { exact: s, cls: '', method: s };
  };
  const req = parse(requiredCase);
  return (
    Boolean(req.method) &&
    list.some((cand) => {
      const c = parse(cand);
      return c.exact === req.exact || (c.method === req.method && (!req.cls || !c.cls || req.cls === c.cls));
    })
  );
}

function evaluateSkipPolicy({ root, staticScans, parsedRun }) {
  const rules = loadAllowedIgnoredTestRules(root);
  const allowedIgnoredCases = [];
  const unexpectedStaticIgnores = [];
  let unattributedIgnoreCount = 0;
  let hasNonRustStaticSkip = false;
  for (const s of staticScans || []) {
    if (/\.rs$/i.test(String(s.rel || ''))) {
      unattributedIgnoreCount += Number(s.unattributedIgnoreCount || 0);
      for (const fn of s.ignoredCases || [])
        (matchesAllowedIgnoredTest(fn, rules, { isStaticFnName: true })
          ? allowedIgnoredCases
          : unexpectedStaticIgnores
        ).push(matchesAllowedIgnoredTest(fn, rules, { isStaticFnName: true }) ? fn : `${s.rel}::${fn}`);
    } else if (s.hasSkipOrTodoMarker) hasNonRustStaticSkip = true;
  }
  const rtSkips = Array.isArray(parsedRun?.skippedCases) ? parsedRun.skippedCases : [];
  const hiddenRuntimeSkipCount = Math.max(0, Number(parsedRun?.skipCount || 0) - rtSkips.length);
  const unexpectedRuntimeSkips = [];
  for (const n of rtSkips)
    (parsedRun?.runnerKind === 'cargo' && matchesAllowedIgnoredTest(n, rules)
      ? allowedIgnoredCases
      : unexpectedRuntimeSkips
    ).push(n);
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

export function resolveDefaultRegressionRunner(root, relPath) {
  const n = String(relPath || '').replace(/\\/g, '/');
  if (n.endsWith('.py')) {
    const py =
      [join(root, '.venv', 'Scripts', 'python.exe'), join(root, '.venv', 'bin', 'python')].find(existsSync) || 'python';
    return existsSync(join(root, 'pytest.ini')) || existsSync(join(root, 'tests', 'conftest.py'))
      ? { cmd: py, args: ['-B', '-m', 'pytest', '-p', 'no:cacheprovider', '-v', n] }
      : { cmd: py, args: ['-B', '-m', 'unittest', '-v', n] };
  }
  if (n.endsWith('.rs')) {
    const m = /^tests\/([^/]+)\.rs$/i.exec(n);
    return { cmd: 'cargo', args: m ? ['test', '--offline', '--test', m[1]] : ['test', '--offline'] };
  }
  if (n.endsWith('_test.dart'))
    return existsSync(join(root, 'scripts', 'flutter.ps1'))
      ? {
          cmd: 'powershell.exe',
          args: [
            '-NoProfile',
            '-ExecutionPolicy',
            'Bypass',
            '-File',
            '.\\scripts\\flutter.ps1',
            'test',
            n.replace(/^app\//i, ''),
          ],
        }
      : { cmd: 'flutter', args: ['test', n] };
  const pkgPath = join(root, 'package.json');
  if (existsSync(pkgPath) && /\.(?:test|spec)\.(?:ts|tsx|jsx|js|mjs|cjs)$/i.test(n)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
      const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
      const testScript = String(pkg.scripts?.test || '');
      const npxCmd = process.platform === 'win32' ? 'npx.cmd' : 'npx';
      if (deps.vitest || /\bvitest\b/i.test(testScript)) return { cmd: npxCmd, args: ['vitest', 'run', n] };
      if (deps.jest || /\bjest\b/i.test(testScript)) return { cmd: npxCmd, args: ['jest', '--runInBand', n] };
    } catch {}
  }
  return {
    cmd: process.execPath,
    args: n.endsWith('.ts')
      ? ['--experimental-strip-types', '--test', '--test-reporter=tap', n]
      : ['--test', '--test-reporter=tap', n],
  };
}

export function collectMandatoryRegressionEntries(root, auditDir, _projectFilesMap) {
  const map = new Map();
  const issues = [];
  const add = (relPath, requiredCases = [], source = 'repo', verifyCmd = undefined, verifyArgs = undefined) => {
    const r = resolveSafePathInsideRoot(root, String(relPath || ''));
    if (!r.ok) {
      issues.push({ source, code: 'REGRESSION_ENTRY_PATH_OUTSIDE_PROJECT', relPath: String(relPath || '') });
      return;
    }
    if (!existsSync(r.absPath)) {
      issues.push({ source, code: 'REGRESSION_TEST_FILE_MISSING', relPath: r.relPath });
      return;
    }
    const p = map.get(r.relPath);
    map.set(r.relPath, {
      relPath: r.relPath,
      requiredCases: [
        ...new Set([...(p?.requiredCases || []), ...(Array.isArray(requiredCases) ? requiredCases : [])]),
      ],
      source: p?.source || source,
      verifyCmd: verifyCmd || p?.verifyCmd,
      verifyArgs: Array.isArray(verifyArgs) && verifyArgs.length ? verifyArgs : p?.verifyArgs,
    });
  };
  const load = (fp, src, sc, cc, mc, psc, ext) => {
    if (!existsSync(fp)) return;
    try {
      const items = ext(JSON.parse(readFileSync(fp, 'utf8')));
      if (!items) {
        issues.push({ source: src, code: sc });
        return;
      }
      for (const it of items) {
        if (!it || typeof it !== 'object' || Array.isArray(it)) {
          issues.push({ source: src, code: mc });
          continue;
        }
        if (it.active === false) continue;
        const rel = String(it.regressionTestRelPath || '').trim();
        if (!rel) {
          issues.push({ source: src, code: psc, defectId: it.defectId || null });
          continue;
        }
        const cmd =
          it.verifyCmd ||
          it.regressionVerifyCmd ||
          (Array.isArray(it.regressionExecution?.command) ? it.regressionExecution.command[0] : undefined);
        const args =
          (Array.isArray(it.verifyArgs) && it.verifyArgs.length ? it.verifyArgs : null) ||
          (Array.isArray(it.regressionVerifyArgs) && it.regressionVerifyArgs.length ? it.regressionVerifyArgs : null) ||
          (Array.isArray(it.regressionExecution?.command) && it.regressionExecution.command.length > 1
            ? it.regressionExecution.command.slice(1)
            : undefined);
        add(rel, it.requiredCases || [], src, cmd, args);
      }
    } catch {
      issues.push({ source: src, code: cc });
    }
  };
  load(
    join(root, 'tests', 'regression-manifest.json'),
    'repo_manifest',
    'REGRESSION_MANIFEST_SCHEMA_INVALID',
    'REGRESSION_MANIFEST_CORRUPT_JSON',
    'REGRESSION_ENTRY_MALFORMED',
    'REGRESSION_ENTRY_PATH_MISSING',
    (d) => (Array.isArray(d?.regressions) ? d.regressions : Array.isArray(d) ? d : null),
  );
  load(
    join(auditDir, 'lessons-regression-index.json'),
    'lessons_index',
    'LESSONS_INDEX_SCHEMA_INVALID',
    'LESSONS_INDEX_CORRUPT_JSON',
    'LESSONS_ENTRY_MALFORMED',
    'LESSONS_ENTRY_PATH_MISSING',
    (d) => (Array.isArray(d) ? d : null),
  );
  return { ok: !issues.length, issues, entries: [...map.values()] };
}

let cachedNodePermFlag = null;
export function resolveNodePermissionFlag(probeFn = null) {
  const runProbe =
    typeof probeFn === 'function'
      ? probeFn
      : (flag) =>
          spawnSync(process.execPath, [flag, '--allow-fs-read=*', '-e', 'process.exit(0)'], {
            encoding: 'utf8',
            timeout: 15000,
            windowsHide: true,
          }).status === 0;
  if (!probeFn && cachedNodePermFlag !== null) return cachedNodePermFlag;
  let resolved = '';
  for (const flag of ['--permission', '--experimental-permission']) {
    if (runProbe(flag)) {
      resolved = flag;
      break;
    }
  }
  if (!probeFn) cachedNodePermFlag = resolved;
  return resolved;
}

let cachedNodeTestIsoNoneFlag = null;
export function resolveNodeTestIsolationNoneFlag(probeFn = null) {
  const runProbe =
    typeof probeFn === 'function'
      ? probeFn
      : (flag) =>
          spawnSync(process.execPath, [flag, '-e', 'process.exit(0)'], {
            encoding: 'utf8',
            timeout: 15000,
            windowsHide: true,
          }).status === 0;
  if (!probeFn && cachedNodeTestIsoNoneFlag !== null) return cachedNodeTestIsoNoneFlag;
  let resolved = '';
  for (const flag of ['--test-isolation=none', '--experimental-test-isolation=none']) {
    if (runProbe(flag)) {
      resolved = flag;
      break;
    }
  }
  if (!probeFn) cachedNodeTestIsoNoneFlag = resolved;
  return resolved;
}

const NODE_VALUED_FLAGS_RO = new Set([
  '--test-reporter',
  '--test-reporter-destination',
  '--test-name-pattern',
  '--test-skip-pattern',
  '--test-concurrency',
  '--test-timeout',
  '--test-shard',
  '--import',
  '--require',
  '-r',
  '--loader',
  '--experimental-loader',
  '--conditions',
  '-C',
  '--env-file',
  '--input-type',
  '--redirect-warnings',
  '--title',
  '--diagnostic-dir',
  '-e',
  '--eval',
  '-p',
  '--print',
]);

export function normalizeReadOnlyNodeVerifyArgs(
  verifyArgs,
  { isoNoneFlag = resolveNodeTestIsolationNoneFlag() } = {},
) {
  const raw = (Array.isArray(verifyArgs) ? verifyArgs : []).map((a) => String(a ?? ''));
  const nodeFlags = [];
  const restAfterScript = [];
  const testPositionals = [];
  let hasTestFlag = false;
  let requestedIsoNone = false;
  let hasExplicitIsoOther = false;
  let hasIncompatibleTestFlag = false;
  let sawInputTypeFlag = false;
  let sawDashDash = false;
  let testInsertPos = -1;

  for (let i = 0; i < raw.length; i++) {
    const a = raw[i];
    if (a === '--') {
      if (!hasTestFlag) {
        restAfterScript.push(...raw.slice(i));
        break;
      }
      sawDashDash = true;
      testPositionals.push(...raw.slice(i + 1));
      break;
    }
    if (!a.startsWith('-') || a === '-') {
      if (!hasTestFlag) {
        restAfterScript.push(...raw.slice(i));
        break;
      }
      testPositionals.push(a);
      continue;
    }
    if (a === '--test') {
      if (!hasTestFlag) testInsertPos = nodeFlags.length;
      hasTestFlag = true;
      continue;
    }
    if (a === '--test-isolation=none' || a === '--experimental-test-isolation=none') {
      requestedIsoNone = true;
      continue;
    }
    if (
      (a === '--test-isolation' || a === '--experimental-test-isolation') &&
      i + 1 < raw.length &&
      String(raw[i + 1]).trim() === 'none'
    ) {
      requestedIsoNone = true;
      i++;
      continue;
    }
    if (a.startsWith('--test-isolation=') || a.startsWith('--experimental-test-isolation=')) {
      hasExplicitIsoOther = true;
      hasIncompatibleTestFlag = true;
      nodeFlags.push(a);
      continue;
    }
    if (a === '--test-isolation' || a === '--experimental-test-isolation') {
      hasExplicitIsoOther = true;
      hasIncompatibleTestFlag = true;
      nodeFlags.push(a);
      if (i + 1 < raw.length) nodeFlags.push(raw[++i]);
      continue;
    }
    if (a === '--input-type' || a.startsWith('--input-type=')) {
      sawInputTypeFlag = true;
    }
    if (
      a.startsWith('--test-') &&
      !/^--test-(?:reporter|reporter-destination|name-pattern)(?:=|$)/.test(a)
    ) {
      hasIncompatibleTestFlag = true;
    }
    nodeFlags.push(a);
    if (NODE_VALUED_FLAGS_RO.has(a) && i + 1 < raw.length) {
      nodeFlags.push(raw[++i]);
    }
  }

  if (!hasTestFlag) {
    if (!requestedIsoNone) return raw;
    return isoNoneFlag ? [isoNoneFlag, ...nodeFlags, ...restAfterScript] : [...nodeFlags, ...restAfterScript];
  }

  const tailPos = sawDashDash ? ['--', ...testPositionals] : testPositionals;
  const idx = testInsertPos >= 0 ? testInsertPos : 0;
  if (isoNoneFlag) {
    const inject = requestedIsoNone || !hasExplicitIsoOther ? ['--test', isoNoneFlag] : ['--test'];
    return [...nodeFlags.slice(0, idx), ...inject, ...nodeFlags.slice(idx), ...tailPos];
  }

  const allJsFiles = testPositionals.length >= 1 && testPositionals.every((p) => /\.(?:mjs|cjs|js)$/i.test(p));
  if (!hasIncompatibleTestFlag && !hasExplicitIsoOther && allJsFiles) {
    if (testPositionals.length === 1) {
      const single = testPositionals[0];
      return [...nodeFlags, ...(single.startsWith('-') ? ['--'] : []), single];
    }
    if (!sawInputTypeFlag) {
      const loader = `import{pathToFileURL}from'node:url';import{resolve}from'node:path';for(const f of ${JSON.stringify(testPositionals)})await import(pathToFileURL(resolve(f)).href);`;
      return [...nodeFlags, '--input-type=module', '-e', loader];
    }
  }
  return [...nodeFlags.slice(0, idx), '--test', ...nodeFlags.slice(idx), ...tailPos];
}

function assessReadOnlySafety(root, verifyCmd, verifyArgs, relList = []) {
  const permFlag = resolveNodePermissionFlag();
  const pats = [
    ...new Set(
      [resolve(root), realpathSafe(root)].flatMap((r) => {
        const s = normalizePathForScan(r).replace(/\/+$/, '');
        return s ? [s, `file:///${s.replace(/^\/+/, '')}`] : [];
      }),
    ),
  ];
  const hitRoot = (t) => {
    const n = normalizePathForScan(t);
    return pats.some((p) => p && n.includes(p));
  };
  const refs = [];
  for (const p of [verifyCmd, ...(Array.isArray(verifyArgs) ? verifyArgs : [])].map((x) => String(x ?? ''))) {
    if (hitRoot(p)) refs.push('ABSOLUTE_ORIGINAL_PROJECT_PATH');
    if (
      /(?:writefile|appendfile|rmsync|unlinksync|renamesync|truncate|copyfile|set-content|out-file|add-content|remove-item|move-item|clear-content)/i.test(
        p,
      ) &&
      /(?:[a-z]:[\\/]|\\\\[^\\]|\/(?:tmp|var|etc|home|users|opt)\/)/i.test(p)
    )
      refs.push('ABSOLUTE_PATH_WRITE_OPERATION');
  }
  const policy = loadTrustedProjectExclusions(root);
  const rootReal = realpathSafe(root);
  for (const rel of relList) {
    const c = inspectSafeProjectEntry(root, rootReal, rel, policy.accepted);
    if (c.allowed && c.lst?.isFile() && c.lst.size <= 2 * 1024 * 1024) {
      try {
        if (hitRoot(readFileSync(c.abs, 'utf8'))) refs.push(`PROJECT_FILE_REFERENCES_ORIGINAL_PATH:${rel}`);
      } catch {}
    }
  }
  const isNodeExe = (() => {
    try {
      if (resolve(String(verifyCmd || '')).toLowerCase() === resolve(process.execPath).toLowerCase()) return true;
    } catch {}
    const b = basename(String(verifyCmd || '')).toLowerCase();
    return b === 'node' || b === 'node.exe';
  })();
  if (!isNodeExe || !permFlag) refs.push('EXTERNAL_OR_UNSANDBOXED_RUNTIME_CANNOT_LOCK_WRITES');
  return refs.length
    ? {
        safeToExecInCopy: false,
        detectedRefs: [...new Set(refs)],
        reason: '只读模式下无法确保原件不可变，已仅执行静态检查并标记未执行',
      }
    : { safeToExecInCopy: true, detectedRefs: [] };
}

function validatePremiseReset(noteRaw, evRel, root, taskId, failureKey, entry) {
  const note = String(noteRaw ?? '').trim();
  const mc = cleanMeaningful(note);
  if (
    mc.length < 12 ||
    /^(?:ok|retry|fixed|done|pass|test|continue|再试一次|重试|继续|已修)+$/i.test(mc) ||
    /(?:没有核实|未核实|没核实|没做过|未做过|未验证|没验证|没有验证|没有测试|没测过|未测试|跳过前提|随便填|敷衍|继续沿用|沿用当前方案|沿用原方案|再运行一遍|再跑一遍|重新跑一遍|再试一遍|看看这次|碰运气|nothing\s+checked|not\s+verified|no\s+test|skipped\s+premise|same\s+approach|rerun\s+again)/i.test(
      note,
    )
  ) {
    return { ok: false, reason: '前提验证记录无效或敷衍，拒绝解除两败熔断' };
  }
  const r = evRel ? resolveSafePathInsideRoot(root, String(evRel)) : { ok: false };
  if (!r.ok || !existsSync(r.absPath) || !r.relPath.toLowerCase().endsWith('.json'))
    return { ok: false, reason: '解除两败熔断必须提供项目内存在的结构化前提实测证据 JSON' };
  let p;
  try {
    p = JSON.parse(readFileSync(r.absPath, 'utf8'));
  } catch {
    return { ok: false, reason: '前提验证 JSON 证据无法解析' };
  }
  if (
    !p ||
    typeof p !== 'object' ||
    Array.isArray(p) ||
    String(p.taskId || '').trim() !== String(taskId || '').trim() ||
    String(p.failureKey || '').trim() !== String(failureKey || '').trim()
  )
    return { ok: false, reason: `前提验证证据必须强绑定 taskId (${taskId}) 与 failureKey (${failureKey})` };
  const evMs =
    typeof (p.recordedAt ?? p.observedAt ?? p.testedAt) === 'number'
      ? (p.recordedAt ?? p.observedAt ?? p.testedAt)
      : Date.parse(String(p.recordedAt ?? p.observedAt ?? p.testedAt ?? ''));
  const lastMs = entry?.lastFailedAt ? Date.parse(entry.lastFailedAt) : 0;
  if (!Number.isFinite(evMs) || (Number.isFinite(lastMs) && lastMs > 0 && evMs < lastMs - 1000))
    return { ok: false, reason: '前提验证实验时间缺失或早于最近一次失败时间' };
  if (
    [p.premise ?? p.hypothesis, p.experiment ?? p.command, p.observation ?? p.result, p.conclusion].some(
      (f) => cleanMeaningful(f).length < 6,
    ) ||
    /(?:继续沿用|沿用当前方案|再运行一遍|未核实|没有测试)/i.test(String(p.conclusion || ''))
  )
    return { ok: false, reason: '前提验证证据缺少有效实验闭环字段' };
  const sha = sha256File(r.absPath);
  if (sha && Array.isArray(entry?.usedEvidenceHashes) && entry.usedEvidenceHashes.includes(sha))
    return { ok: false, reason: '该前提实验证据已使用过，请提交新实验证据' };
  return { ok: true, note: scrubText(note), evidenceRelPath: r.relPath, evidenceSha256: sha };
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
  const existingContract = findExistingContract(root, taskId);
  const effectiveRo = Boolean(readOnly || existingContract?.contract?.readOnly);
  const auditDir = resolveStudioAuditDir(root, effectiveRo, auditDirOverride);
  mkdirSync(auditDir, { recursive: true });
  const failVerify = (p) => {
    invalidateTaskVerifyPass(auditDir, taskId, p.code, failureKey, { stage: p.stage });
    return p;
  };

  if (!allowPartialDebug) {
    const cmdStr = [verifyCmd, ...verifyArgs]
      .map((x) => {
        const s = String(x ?? '').trim();
        return /\s/.test(s) && !/^["'].*["']$/.test(s) ? `"${s}"` : s;
      })
      .filter(Boolean)
      .join(' ');
    const cliSkip = detectCliSkipFilter(cmdStr);
    if (cliSkip)
      return failVerify({
        ok: false,
        stage: 'verify_preflight',
        code: 'VERIFY_CLI_SKIP_FILTER_REJECTED',
        command: [verifyCmd, ...verifyArgs],
        matchedFilter: cliSkip.matched,
        reason: `验证命令包含跳测过滤参数 (${cliSkip.matched})`,
      });
  }
  const hygiene = checkCommentHygiene(root);
  if (!hygiene.ok && !effectiveRo)
    return failVerify({
      ok: false,
      stage: 'tidy_before_freeze',
      code: hygiene.issues.every((x) => x.includes('装饰横线')) ? 'COMMENT_WEEDS_FOUND' : 'TIDY_BEFORE_FREEZE_FAILED',
      issues: hygiene.issues,
    });

  const breakerPath = join(auditDir, 'circuit-breaker.json');
  const breaker = existsSync(breakerPath) ? JSON.parse(readFileSync(breakerPath, 'utf8')) : {};
  const scopeKey = buildBreakerScopeKey(root, taskId, failureKey);
  const curEntry = breaker[scopeKey];
  const curStrikes = Number(curEntry?.strikes || 0);
  if (curStrikes >= 2) {
    if (!premiseResetNote)
      return failVerify({
        ok: false,
        stage: 'circuit_breaker',
        code: 'TWO_STRIKE_PREMISE_CHECK_REQUIRED',
        strikes: curStrikes,
        reason: `故障项 (${failureKey}) 连续失败 ${curStrikes} 次，触发两败熔断`,
      });
    const cp = validatePremiseReset(premiseResetNote, premiseEvidenceRelPath, root, taskId, failureKey, curEntry);
    if (!cp.ok)
      return failVerify({
        ok: false,
        stage: 'circuit_breaker',
        code: 'INVALID_PREMISE_RESET_NOTE',
        strikes: curStrikes,
        reason: cp.reason,
      });
    const pPath = join(auditDir, `premise-check-${taskId}-${failureKey.replace(/[^a-zA-Z0-9._-]/g, '_')}.json`);
    atomicWriteJson(pPath, {
      projectScope: scopeKey.split('::')[0],
      taskId,
      failureKey,
      previousStrikes: curStrikes,
      premiseVerifiedNote: cp.note,
      premiseEvidenceRelPath: cp.evidenceRelPath,
      premiseEvidenceSha256: cp.evidenceSha256,
      recordedAt: new Date().toISOString(),
    });
    breaker[scopeKey] = {
      strikes: 0,
      taskId,
      failureKey,
      premiseVerifiedNote: cp.note,
      premiseRecordPath: effectiveRo ? pPath : relative(root, pPath).replace(/\\/g, '/'),
      premiseEvidenceSha256: cp.evidenceSha256,
      usedEvidenceHashes: [...new Set([...(curEntry?.usedEvidenceHashes || []), cp.evidenceSha256].filter(Boolean))],
      resetAt: new Date().toISOString(),
    };
    writeProtectedAuditFile(root, breakerPath, breaker);
  }

  const frozenFiles = hygiene.fileHashes;
  const manifestSha256 = sha256Text(JSON.stringify(frozenFiles));
  const frozenDoc = {
    schema: 3,
    taskId,
    readOnly: effectiveRo,
    auditDir,
    frozenAt: new Date().toISOString(),
    fileCount: Object.keys(frozenFiles).length,
    manifestSha256,
    files: frozenFiles,
  };
  const frozenPath = join(auditDir, 'frozen-candidate.json');
  const taskFrozenPath = join(auditDir, `frozen-candidate-${taskId}.json`);
  writeProtectedAuditFile(root, frozenPath, frozenDoc);
  writeProtectedAuditFile(root, taskFrozenPath, frozenDoc);

  if (effectiveRo) {
    const safety = assessReadOnlySafety(root, verifyCmd, verifyArgs, Object.keys(frozenFiles));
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
  let roSb = null;
  let sbBefore = null;
  if (effectiveRo) {
    roSb = mkdtempSync(join(tmpdir(), 'studio-ro-sandbox-'));
    copyProjectToIsolatedSandbox(root, roSb);
    sbBefore = collectProjectSourceHashes(roSb);
    const realSb = realpathSafe(roSb);
    const permFlag = resolveNodePermissionFlag();
    const roVerifyArgs = normalizeReadOnlyNodeVerifyArgs(verifyArgs);
    execCwd = realSb;
    execCmd = process.execPath;
    execArgs = [permFlag, '--allow-fs-read=*', `--allow-fs-write=${realSb}`, ...roVerifyArgs];
  }
  let res;
  let sbDiff = null;
  try {
    res = spawnCommandCrossPlatform(execCmd, execArgs, {
      cwd: execCwd,
      env: cleanEnv,
      encoding: 'utf8',
      windowsHide: true,
    });
    if (effectiveRo && roSb) sbDiff = diffHashMaps(sbBefore, collectProjectSourceHashes(roSb));
  } finally {
    if (roSb) {
      try {
        rmSync(roSb, { recursive: true, force: true });
      } catch {}
    }
  }

  const rootDiff = diffHashMaps(frozenFiles, collectProjectSourceHashes(root));
  if (
    effectiveRo &&
    ((sbDiff && sbDiff.drifted.length) ||
      /ERR_ACCESS_DENIED|FileSystemWrite/i.test(`${res?.stdout || ''}\n${res?.stderr || ''}`))
  ) {
    return failVerify({
      ok: false,
      stage: 'read_only_violation',
      code: 'READ_ONLY_MUTATION_BLOCKED',
      attemptedMutations: sbDiff?.drifted || [],
      added: sbDiff?.added || [],
      removed: sbDiff?.removed || [],
      modified: sbDiff?.modified || [],
      originalPreserved: !rootDiff.drifted.length,
    });
  }

  const refTestRels = extractReferencedTestRelPaths(root, verifyArgs, verifyCmd);
  const staticScans = refTestRels.map((rel) => ({ rel, ...scanTestFileSourceMarkers(join(root, rel)) }));
  const parsedRun = parseTestRunnerOutput({
    cmd: verifyCmd,
    args: verifyArgs,
    stdout: res?.stdout || '',
    stderr: res?.stderr || '',
    exitCode: res?.status ?? 1,
  });
  const skipPol = evaluateSkipPolicy({ root, staticScans, parsedRun });
  const testSummary = {
    ...parsedRun,
    allowedIgnoredCases: skipPol.allowedIgnoredCases,
    unexpectedSkipCount: skipPol.unexpectedSkipCount,
  };

  if (parsedRun.isSyntaxOnly && (existingContract || !allowPartialDebug))
    return failVerify({
      ok: false,
      stage: 'verification',
      code: 'VERIFY_SYNTAX_ONLY_NOT_ACCEPTED',
      reason: '仅语法/静态/文本检查不得替代真实验证',
    });
  if (res.status !== 0 || res.error) {
    const prev = breaker[scopeKey];
    const nextStrikes = Number(prev?.strikes || 0) + 1;
    breaker[scopeKey] = {
      ...(Array.isArray(prev?.usedEvidenceHashes) ? { usedEvidenceHashes: prev.usedEvidenceHashes } : {}),
      strikes: nextStrikes,
      taskId,
      failureKey,
      lastFailureCode: 'VERIFY_FAILED',
      lastFailedAt: new Date().toISOString(),
    };
    writeProtectedAuditFile(root, breakerPath, breaker);
    const ffPath = join(auditDir, `first-failure-${taskId}.json`);
    if (!existsSync(ffPath))
      writeProtectedAuditFile(root, ffPath, {
        ok: false,
        taskId,
        failureKey,
        capturedAt: new Date().toISOString(),
        command: [verifyCmd, ...verifyArgs],
        exitCode: res.status ?? 1,
        stdout: scrubText(res.stdout),
        stderr: scrubText(res.stderr),
        failedTestFiles: refTestRels,
        failedCaseNames: parsedRun.failedCases,
        frozenManifestSha256: manifestSha256,
        sourceSnapshot: effectiveRo ? undefined : captureSmallSourceContents(root, frozenFiles),
      });
    const spawnMeta = res?.error
      ? {
          spawnErrorCode: `SPAWN_ERROR_${res.error.code || 'UNKNOWN'}`,
          stderr: scrubText(res.stderr),
          reason: `命令启动失败 (SPAWN_ERROR_${res.error.code || 'UNKNOWN'}): ${res.error.message || String(res.error)}`,
        }
      : {};
    return failVerify({
      ok: false,
      stage: 'verification',
      code: 'VERIFY_FAILED',
      strikes: nextStrikes,
      firstFailurePreservedAt: existsSync(ffPath) ? ffPath : null,
      exitCode: res.status ?? 1,
      ...spawnMeta,
    });
  }
  if (parsedRun.isTestRunner) {
    if (skipPol.blocked)
      return failVerify({
        ok: false,
        stage: 'verification',
        code: 'VERIFY_SKIPPED_OR_TODO_REJECTED',
        skippedCases: parsedRun.skippedCases,
        todoCases: parsedRun.todoCases,
        unexpectedStaticIgnores: skipPol.unexpectedStaticIgnores,
        unattributedIgnoreCount: skipPol.unattributedIgnoreCount,
        unexpectedRuntimeSkips: skipPol.unexpectedRuntimeSkips,
        hiddenRuntimeSkipCount: skipPol.hiddenRuntimeSkipCount,
        reason: '检测到未列入白名单的 SKIP/ignore 或 TODO',
      });
    if (parsedRun.realPassedCount <= 0)
      return failVerify({
        ok: false,
        stage: 'verification',
        code: 'VERIFY_ZERO_REAL_PASSED_TESTS',
        reason: '测试退出 0 但真实通过数为 0，拒绝假绿',
      });
  }
  if (rootDiff.drifted.length)
    return failVerify({
      ok: false,
      stage: 'post_verify_freeze_check',
      code: 'FROZEN_CANDIDATE_MUTATED_AFTER_VERIFY',
      mutated: rootDiff.drifted,
      ...rootDiff,
    });

  const ffPath = join(auditDir, `first-failure-${taskId}.json`);
  if (!allowPartialDebug && existsSync(ffPath)) {
    try {
      const ff = JSON.parse(readFileSync(ffPath, 'utf8'));
      const missF = (ff.failedTestFiles || []).filter((f) => !refTestRels.includes(f));
      if (missF.length)
        return failVerify({
          ok: false,
          stage: 'target_reverification',
          code: 'TARGET_FAILURE_FILE_NOT_RUN',
          unresolvedFiles: missF,
          reason: `未复测首败文件: ${missF.join(', ')}`,
        });
      const missC = (ff.failedCaseNames || []).filter((c) => !hasMatchedCaseIdentity(c, parsedRun.passedCases));
      if (missC.length)
        return failVerify({
          ok: false,
          stage: 'target_reverification',
          code: 'TARGET_FAILURE_CASE_MISSING_OR_UNVERIFIED',
          missingCases: missC,
          reason: `首败用例未通过: ${missC.join(', ')}`,
        });
    } catch {}
  }

  const mandatoryRegressionsVerified = [];
  if (existingContract && !effectiveRo && !allowPartialDebug) {
    const scan = collectMandatoryRegressionEntries(root, auditDir, frozenFiles);
    if (!scan.ok)
      return failVerify({
        ok: false,
        stage: 'mandatory_regression',
        code: 'MANDATORY_REGRESSION_MANIFEST_OR_FILE_MISSING',
        manifestIssues: scan.issues,
        reason: '回归清单损坏或必跑测试文件缺失',
      });
    const failedRegs = [];
    for (const ent of scan.entries) {
      if (
        refTestRels.includes(ent.relPath) &&
        ent.requiredCases.every((c) => hasMatchedCaseIdentity(c, parsedRun.passedCases))
      ) {
        mandatoryRegressionsVerified.push({
          relPath: ent.relPath,
          source: ent.source,
          passedCount: parsedRun.realPassedCount,
          passedCases: parsedRun.passedCases,
        });
        continue;
      }
      const stScan = scanTestFileSourceMarkers(join(root, ent.relPath));
      const runner =
        ent.verifyCmd && Array.isArray(ent.verifyArgs) && ent.verifyArgs.length
          ? { cmd: ent.verifyCmd, args: ent.verifyArgs }
          : resolveDefaultRegressionRunner(root, ent.relPath);
      const rRun = spawnCommandCrossPlatform(runner.cmd, runner.args, {
        cwd: root,
        env: cleanEnv,
        encoding: 'utf8',
        windowsHide: true,
      });
      const rParsed = parseTestRunnerOutput({
        cmd: runner.cmd,
        args: runner.args,
        stdout: rRun.stdout,
        stderr: rRun.stderr,
        exitCode: rRun.status ?? 1,
      });
      const rSkip = evaluateSkipPolicy({ root, staticScans: [{ rel: ent.relPath, ...stScan }], parsedRun: rParsed });
      const miss = ent.requiredCases.filter((c) => !hasMatchedCaseIdentity(c, rParsed.passedCases));
      if (
        rRun.status === 0 &&
        !rRun.error &&
        !rParsed.isSyntaxOnly &&
        !rSkip.blocked &&
        rParsed.failCount === 0 &&
        rParsed.realPassedCount >= 1 &&
        !miss.length
      )
        mandatoryRegressionsVerified.push({
          relPath: ent.relPath,
          source: ent.source,
          passedCount: rParsed.realPassedCount,
          passedCases: rParsed.passedCases,
        });
      else
        failedRegs.push({
          relPath: ent.relPath,
          source: ent.source,
          exitCode: rRun.status ?? 1,
          staticSkipOrTodo:
            rSkip.hasNonRustStaticSkip || rSkip.unexpectedStaticIgnores.length > 0 || rSkip.unattributedIgnoreCount > 0,
          missingCases: miss,
        });
    }
    if (failedRegs.length)
      return failVerify({
        ok: false,
        stage: 'mandatory_regression',
        code: 'MANDATORY_REGRESSION_FAILED',
        failedRegressions: failedRegs,
        reason: `必跑回归未通过: ${failedRegs.map((f) => f.relPath).join(', ')}`,
      });
  }

  const prevPass = breaker[scopeKey];
  breaker[scopeKey] = {
    ...(Array.isArray(prevPass?.usedEvidenceHashes) ? { usedEvidenceHashes: prevPass.usedEvidenceHashes } : {}),
    strikes: 0,
    taskId,
    failureKey,
    passedAt: new Date().toISOString(),
  };
  writeProtectedAuditFile(root, breakerPath, breaker);

  if (!existingContract || allowPartialDebug) {
    const debugPath = join(auditDir, `debug-verify-${taskId}.json`);
    writeProtectedAuditFile(root, debugPath, {
      ok: true,
      scope: 'single_command_debug',
      deliveryQualified: false,
      hasContract: Boolean(existingContract),
      taskId,
      verifiedAt: new Date().toISOString(),
      command: [verifyCmd, ...verifyArgs],
      exitCode: 0,
      testSummary,
      manifestSha256,
      frozenFiles,
    });
    return {
      ok: true,
      code: allowPartialDebug ? 'PARTIAL_DEBUG_VERIFIED' : 'SINGLE_COMMAND_FROZEN_NO_CONTRACT',
      scope: 'single_command_debug',
      deliveryQualified: false,
      auditDir,
      frozenPath,
      verifyResultPath: debugPath,
      manifestSha256,
      frozenFiles,
      testSummary,
    };
  }
  const nowIso = new Date().toISOString();
  const verifyResultPath = join(auditDir, `verify-pass-${taskId}.json`);
  const contractSha256 = existingContract?.jsonPath ? sha256File(existingContract.jsonPath) : null;
  writeProtectedAuditFile(root, verifyResultPath, {
    ok: true,
    schema: 4,
    taskId,
    contractRevision: existingContract.contract.revision || 1,
    contractSha256,
    validForCurrentContract: true,
    invalidatedByLaterFailure: false,
    deliveryQualified: true,
    verifiedAt: nowIso,
    command: [verifyCmd, ...verifyArgs],
    executedTestFiles: refTestRels,
    testSummary,
    mandatoryRegressionsVerified,
    exitCode: 0,
    manifestSha256,
    frozenFiles,
    firstFailureStillPreserved: existsSync(ffPath),
  });
  const latestPath = join(auditDir, `verify-latest-${taskId}.json`);
  writeProtectedAuditFile(root, latestPath, {
    ok: true,
    taskId,
    code: 'VERIFIED_ON_FROZEN_CANDIDATE',
    failureKey,
    manifestSha256,
    at: nowIso,
  });
  try {
    patchTrustedProtectedSnapshot(root, [breakerPath, frozenPath, taskFrozenPath, verifyResultPath, latestPath]);
  } catch {}
  return {
    ok: true,
    code: 'VERIFIED_ON_FROZEN_CANDIDATE',
    deliveryQualified: true,
    auditDir,
    frozenPath,
    verifyResultPath,
    manifestSha256,
    frozenFiles,
    testSummary,
    mandatoryRegressionsVerified,
  };
}

export function verifyFrozenCandidateUnchanged(projectDir, taskId = '') {
  const root = resolve(projectDir);
  const taskFp = taskId ? join(root, '.audit', `frozen-candidate-${taskId}.json`) : '';
  const fp = taskFp && existsSync(taskFp) ? taskFp : join(root, '.audit', 'frozen-candidate.json');
  if (!existsSync(fp))
    return { ok: false, code: 'NO_FROZEN_CANDIDATE', drifted: [], added: [], removed: [], modified: [] };
  const diff = diffHashMaps(JSON.parse(readFileSync(fp, 'utf8')).files, collectProjectSourceHashes(root));
  return {
    ok: !diff.drifted.length,
    code: diff.drifted.length ? 'FROZEN_CANDIDATE_MUTATED_AFTER_VERIFY' : 'OK',
    ...diff,
  };
}

export function executeAndVerifyRegressionTest(root, relPath, verifyCmd, verifyArgs, requiredCases = []) {
  const absTarget = resolve(root, relPath);
  const normRel = relPath.replace(/\\/g, '/');
  const def = resolveDefaultRegressionRunner(root, normRel);
  const cmd = verifyCmd || def.cmd;
  const customArgs = Array.isArray(verifyArgs) && verifyArgs.length ? verifyArgs.map((a) => String(a ?? '')) : null;
  const args = customArgs || def.args;
  const sem = detectCommandSemantics(cmd, args);
  if (sem.isSyntaxOnly) throw new Error(`LESSON_SYNTAX_CHECK_NOT_EXECUTION:${normRel}`);
  if (customArgs) {
    const okTarget =
      (sem.runnerKind === 'cargo' && normRel.endsWith('.rs')) ||
      customArgs.some((a) => {
        const s = a.trim();
        if (!s || s.startsWith('-')) return false;
        const rAbs = isAbsolute(s) ? resolve(s) : resolve(root, s);
        const nArg = normalizePathForScan(rAbs);
        const nAbs = normalizePathForScan(absTarget);
        return (
          nArg === nAbs ||
          (normRel.startsWith('app/') && normalizePathForScan(resolve(root, 'app', s)) === nAbs) ||
          (sem.runnerKind === 'unittest' &&
            customArgs.includes('discover') &&
            existsSync(rAbs) &&
            statSync(rAbs).isDirectory() &&
            nAbs.startsWith(`${nArg}/`))
        );
      });
    if (!okTarget)
      throw new Error(`LESSON_VERIFY_ARGS_TARGET_MISMATCH:expected=${normRel},actual=${JSON.stringify(customArgs)}`);
  }
  if (scanTestFileSourceMarkers(absTarget).hasSkipOrTodoMarker)
    throw new Error(`LESSON_REGRESSION_SKIPPED_OR_TODO_FORBIDDEN:${normRel}`);
  const cleanEnv = { ...process.env };
  delete cleanEnv.NODE_TEST_CONTEXT;
  const run = spawnCommandCrossPlatform(cmd, args, { cwd: root, env: cleanEnv, encoding: 'utf8', windowsHide: true });
  if (run.status !== 0 || run.error)
    throw new Error(
      `LESSON_REGRESSION_TEST_FAILED:${normRel}:exit=${run.status ?? 1}${run.error ? `:SPAWN_ERROR_${run.error.code || 'UNKNOWN'}` : ''}`,
    );
  const parsed = parseTestRunnerOutput({
    cmd,
    args,
    stdout: run.stdout,
    stderr: run.stderr,
    exitCode: run.status ?? 0,
  });
  if (parsed.isSyntaxOnly) throw new Error(`LESSON_SYNTAX_CHECK_NOT_EXECUTION:${normRel}`);
  if (parsed.skipCount > 0 || parsed.todoCount > 0)
    throw new Error(`LESSON_REGRESSION_SKIPPED_OR_TODO_FORBIDDEN:${normRel}`);
  if (parsed.realPassedCount <= 0) throw new Error(`LESSON_REGRESSION_EXECUTED_ZERO_TESTS:${normRel}`);
  const miss = requiredCases.filter((c) => !hasMatchedCaseIdentity(c, parsed.passedCases));
  if (miss.length) throw new Error(`LESSON_TARGET_CASE_MISSING_FROM_EXECUTION:${normRel}:${miss.join(',')}`);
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
  if (!projectDir || !defectId || !regressionTestRelPath) throw new Error('SYNC_REGRESSION_ARGS_REQUIRED');
  const root = resolve(projectDir);
  const reg = resolveSafePathInsideRoot(root, regressionTestRelPath);
  if (!reg.ok || !existsSync(reg.absPath) || !isAcceptedRegressionTestFile(root, reg.relPath))
    throw new Error(`SYNC_REGRESSION_INVALID_TEST:${regressionTestRelPath}`);
  const execProof = executeAndVerifyRegressionTest(root, reg.relPath, verifyCmd, verifyArgs, requiredCases);
  const manifestPath = join(root, 'tests', 'regression-manifest.json');
  let doc = { schema: 1, regressions: [] };
  if (existsSync(manifestPath)) {
    try {
      const p = JSON.parse(readFileSync(manifestPath, 'utf8'));
      if (Array.isArray(p?.regressions)) doc = p;
    } catch {}
  }
  if (supersedeDefectId) {
    if (cleanMeaningful(supersedeReason).length < 6) throw new Error('SYNC_REGRESSION_SUPERSEDE_REASON_REQUIRED');
    for (const item of doc.regressions)
      if (item.defectId === supersedeDefectId) {
        item.active = false;
        item.supersededBy = defectId;
        item.supersedeReason = scrubText(supersedeReason);
        item.supersededAt = new Date().toISOString();
      }
  }
  const record = {
    defectId,
    active: true,
    symptom: scrubText(symptom),
    regressionTestRelPath: reg.relPath,
    requiredCases: requiredCases.length ? requiredCases : execProof.passedCases,
    ...(verifyCmd ? { verifyCmd } : {}),
    ...(Array.isArray(verifyArgs) && verifyArgs.length ? { verifyArgs } : {}),
    updatedAt: new Date().toISOString(),
  };
  const idx = doc.regressions.findIndex((x) => x.defectId === defectId);
  if (idx >= 0) doc.regressions[idx] = record;
  else doc.regressions.push(record);
  atomicWriteJson(manifestPath, doc);
  return { ok: true, manifestPath, record, executedTests: execProof.executedTests };
}

export function selectSandboxCopyFileSet({ root, frozenFiles, focusRelPaths = [], maxFiles = 1000 }) {
  const allRels = Object.keys(frozenFiles || {}).sort();
  if (allRels.length <= maxFiles) return { files: allRels, focused: false, totalFrozenCount: allRels.length };
  const frozenSet = new Set(allRels);
  const selected = new Set();
  const tryAdd = (raw) => {
    const n = String(raw || '')
      .replace(/\\/g, '/')
      .replace(/^\.\//, '');
    if (selected.size >= maxFiles || !n || !frozenSet.has(n) || selected.has(n)) return false;
    selected.add(n);
    return true;
  };
  for (const r of (focusRelPaths || [])
    .map((x) =>
      String(x || '')
        .replace(/\\/g, '/')
        .replace(/^\.\//, ''),
    )
    .filter(Boolean))
    tryAdd(r);
  if (root && existsSync(join(root, '.git'))) {
    for (const [args, slice3] of [
      [['status', '--porcelain'], true],
      [['diff', '--name-only', 'HEAD'], false],
    ]) {
      try {
        const r = spawnSync('git', args, { cwd: root, encoding: 'utf8', windowsHide: true, timeout: 4000 });
        if (r.status === 0 && r.stdout)
          for (const l of r.stdout.split(/\r?\n/)) {
            const p = (slice3 ? l.slice(3).trim().replace(/^"|"$/g, '').split(' -> ').pop() : l.trim()) || '';
            if (p) tryAdd(p);
          }
      } catch {}
    }
  }
  for (const r of allRels) if (SANDBOX_ROOT_CFG_RE.test(r)) tryAdd(r);
  const queue = [...selected];
  const expanded = new Set();
  const focusDirs = new Set();
  while (queue.length && selected.size < maxFiles) {
    const cur = queue.shift();
    if (expanded.has(cur)) continue;
    expanded.add(cur);
    const dn = dirname(cur).replace(/\\/g, '/') === '.' ? '' : dirname(cur).replace(/\\/g, '/');
    if (dn) {
      focusDirs.add(dn);
      for (let wd = dn; wd;) {
        tryAdd(`${wd}/package.json`);
        tryAdd(`${wd}/Cargo.toml`);
        const p = dirname(wd).replace(/\\/g, '/');
        if (!p || p === '.' || p === wd) break;
        wd = p;
      }
    }
    if (root && /\.(?:mjs|cjs|js|jsx|ts|tsx)$/i.test(cur) && existsSync(join(root, cur))) {
      try {
        for (const m of readFileSync(join(root, cur), 'utf8').matchAll(
          /(?:from\s+|import\s*\(\s*|require\s*\(\s*)(['"])(\.\.?\/[^'"]+)\1/g,
        )) {
          const res = relative(root, resolve(root, dn ? `${dn}/${m[2]}` : m[2])).replace(/\\/g, '/');
          for (const c of [
            res,
            `${res}.mjs`,
            `${res}.js`,
            `${res}.cjs`,
            `${res}.ts`,
            `${res}/index.mjs`,
            `${res}/index.js`,
          ])
            if (tryAdd(c)) queue.push(c);
        }
      } catch {}
    }
  }
  for (const r of allRels) {
    if (selected.size >= maxFiles) break;
    const d = dirname(r).replace(/\\/g, '/');
    if (focusDirs.has(d === '.' ? '' : d)) tryAdd(r);
  }
  return { files: [...selected], focused: true, totalFrozenCount: allRels.length };
}
