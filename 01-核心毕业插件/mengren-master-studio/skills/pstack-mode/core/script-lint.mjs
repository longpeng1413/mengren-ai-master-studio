import { existsSync, lstatSync, readdirSync, readFileSync } from 'node:fs';
import { isAbsolute, join, relative, resolve } from 'node:path';
import { resolveActiveProfiles } from '../profiles/index.mjs';
import { escapeRegExp, isPlainObject, normalizePathKey, toSet } from './fs-safety.mjs';
import { QA_NEGATIVE_EVENT_HAD_HAS_RE } from './qa-auditor.mjs';

const PRECOND_RE =
  /^(?:(?:had|has)[A-Z_]\w*|found[A-Z0-9_]?\w*|target(?:Found|Present|Exists|Btn)|elementFound|is(?:Present|Visible)|btn|button|el|element|locator|selector|panel|dialog|modal|trigger|control)$/i;

const SL_NET_NEG_RE =
  /(?:(?:forbidden|prohibited|blocked|leaked|storm|unexpected|unauthorized|redundant|duplicate|extra|spurious|net|rest)Req\w*|(?:rest|backend|api|http)Poll\w*|pollCount\w*|rateLimit429\w*|req(?:uest)?Count\w*|requests\.length)/i;

const SL_NET_POS_RE =
  /(?:total(?:Observed|BackendReq\w*|NetworkReq\w*|Req\w*)|(?:observed|captured)(?:Req\w*|Event\w*)|matchedEvent\w*|networkEvent\w*|requestsObserved|backendRequestsTotal|httpRequestsObserved|wsMessagesObserved|telemetryCount|(?:allRequests|captured|observed|networkLogs)\.length)/i;

const ASYNC_CTX_RE =
  /\b(?:sleep|wait|delay|setTimeout|poll|sampl(?:e|ing)|mask|loading|debounce|overlay|spinner|toast|observe|frame|tick|raf|requestAnimationFrame|waitFor(?:Timeout|Selector))\b/i;

const VERIFY_FILE_RE = /^(?:verify-.*|.*(?:robot|e2e|qa-gate|acceptance).*)\.(?:mjs|js|cjs|ts)$/i;

const PREV_RE_KW = toSet('return case throw in of typeof void delete new else do yield await');

const CTRL_KW = toSet('if for while switch catch with else try finally do return function class constructor get set');

const GUI_CORE =
  'playwright|puppeteer|cypress|tauri-driver|winappdriver|pywinauto|uiautomation|cua-driver|BrowserWindow|Page\\.captureScreenshot|flutter\\s+drive';

const CDP_HOST = '(?:localhost|127\\.0\\.0\\.1):9222';

const GUI_SIG_RE = new RegExp(
  `\\b(?:${GUI_CORE}|selenium|webdriverio|WebView2|Runtime\\.evaluate|page\\.(?:goto|locator|screenshot)|windowTitle|screencap|connected[A-Za-z0-9_]*AndroidTest)\\b|${CDP_HOST}`,
  'i',
);

const GUI_DRV_RE = new RegExp(
  `\\b(?:${GUI_CORE}|page\\.(?:goto|click|locator)|browser\\.newPage|chromium\\.launch|adb\\b)\\b|${CDP_HOST}`,
  'i',
);

const SHOT_CALL_RE =
  /\b(?:(?:capture|take|save)Screenshot|captureWindow|grabScreen|copyFromScreen|screenshot|screencap)\s*\(/gi;

const SHOT_STR_RE = /['"`]Page\.captureScreenshot['"`]|\badb\b[^\n;]{0,120}\bscreencap\b|['"`]screencap['"`]/gi;

const CONTENT_CHK_RE =
  /\b(?:contentIntegrity|text(?:Audit|Integrity|Sample)|uiText(?:Audit|Samples|Checks)?|renderedText(?:Samples)?|visibleTexts?|capturedTexts|ocrTexts?|getVisibleTexts|garbled|mojibake|detectTextCorruption|corruptedText|ufffd|(?:assert|check|verify|checkUi|audit)Text|allInnerTexts|allTextContents|ariaSnapshot|dumpWindowHierarchy)\b|\\uFFFD|\uFFFD|锟斤拷/i;

const FAIL_COND_RE =
  /!\s*(?:ok|passed?|success|valid|healthy|allOk)\b|(?:ok|passed?|success|valid|healthy|allOk)\s*===?\s*false\b|===?\s*false\b|\b(?:err(?:or)?|fail(?:ed|ure)?|has(?:Error|Failure)|(?:issues|errors)\.length)\b/;

const EX_GRP =
  'allowHeadless(?:Ci)?|allow(?:Cold)?Mask|allowFailure|skipMaskCheck|ignoreFailure|bypassGate|gateBypass|(?:cold)?[Mm]askExempted|failureExempted|exempt[A-Z]\\w*';

const EX_ASSIGN_RE = new RegExp(`\\b(${EX_GRP})\\s*(?:=|:)\\s*true\\b`, 'g');

const EX_GUARD_RE = new RegExp(
  `\\b(?:if\\s*\\([^)\\n]{0,120}\\b(${EX_GRP})\\b[^)\\n]{0,120}\\)|!\\s*(${EX_GRP})\\s*&&)`,
  'g',
);

export function stripJsCommentsPreserveLines(source, stripStrings = false) {
  const src = String(source ?? '');
  const len = src.length;
  let [out, i, prevSig, prevWord] = ['', 0, '', ''];
  if (src.startsWith('#!')) while (i < len && src[i] !== '\n') ((out += ' '), i++);
  const tplStack = [];
  const scanTpl = () => {
    for (; i < len;) {
      const c = src[i];
      if (c === '\\' && i + 1 < len) {
        out += stripStrings ? (src[i + 1] === '\n' ? ' \n' : '  ') : c + src[i + 1];
        i += 2;
        continue;
      }
      if (c === '$' && src[i + 1] === '{') {
        out += '${';
        i += 2;
        tplStack.push(0);
        return;
      }
      out += c === '`' ? '`' : stripStrings ? (c === '\n' ? '\n' : ' ') : c;
      i++;
      if (c === '`') return;
    }
  };
  while (i < len) {
    const [ch, next] = [src[i], src[i + 1] || ''];
    if (ch === '/' && next === '/') {
      for (out += '  ', i += 2; i < len && src[i] !== '\n'; i++) out += ' ';
      continue;
    }
    if (ch === '/' && next === '*') {
      for (out += '  ', i += 2; i < len && !(src[i] === '*' && src[i + 1] === '/'); i++)
        out += src[i] === '\n' ? '\n' : ' ';
      if (i < len) ((out += '  '), (i += 2));
      continue;
    }
    if (ch === '`') {
      out += ch;
      i++;
      scanTpl();
      [prevSig, prevWord] = [ch, ''];
      continue;
    }
    if (ch === '{' && tplStack.length) {
      tplStack[tplStack.length - 1]++;
      out += ch;
      [prevSig, prevWord] = [ch, ''];
      i++;
      continue;
    }
    if (ch === '}' && tplStack.length) {
      if (tplStack[tplStack.length - 1] > 0) {
        tplStack[tplStack.length - 1]--;
        out += ch;
        [prevSig, prevWord] = [ch, ''];
        i++;
      } else {
        tplStack.pop();
        out += ch;
        i++;
        scanTpl();
        [prevSig, prevWord] = ['`', ''];
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      out += ch;
      for (i++; i < len;) {
        const c = src[i];
        if (c === '\\' && i + 1 < len) {
          out += stripStrings ? (src[i + 1] === '\n' ? ' \n' : '  ') : c + src[i + 1];
          i += 2;
          continue;
        }
        out += c === ch ? ch : stripStrings ? (c === '\n' ? '\n' : ' ') : c;
        i++;
        if (c === ch) break;
      }
      [prevSig, prevWord] = [ch, ''];
      continue;
    }
    if (ch === '/' && (!prevSig || '([{,;:!&|?+-*%^~<>=\n'.includes(prevSig) || PREV_RE_KW.has(prevWord))) {
      out += ch;
      let inCls = false;
      for (i++; i < len;) {
        const c = src[i];
        if (c === '\\' && i + 1 < len) {
          out += stripStrings ? '  ' : c + src[i + 1];
          i += 2;
          continue;
        }
        if (c === '[') inCls = true;
        else if (c === ']') inCls = false;
        else if (c === '/' && !inCls) {
          out += c;
          i++;
          while (i < len && /[a-z]/i.test(src[i])) out += src[i++];
          break;
        }
        out += c === '\n' ? '\n' : stripStrings ? ' ' : c;
        i++;
        if (c === '\n') break;
      }
      [prevSig, prevWord] = ['/', ''];
      continue;
    }
    if (/[A-Za-z_$]/.test(ch)) {
      let j = i + 1;
      while (j < len && /[A-Za-z0-9_$]/.test(src[j])) j++;
      prevWord = src.slice(i, j);
      out += prevWord;
      prevSig = prevWord[prevWord.length - 1];
      i = j;
      continue;
    }
    out += ch;
    if (!/\s/.test(ch) || ch === '\n') [prevSig, prevWord] = [ch, ''];
    i++;
  }
  return out;
}

const offsetToLine = (t, off) => {
  let line = 1;
  for (let i = 0; i < off && i < t.length; i++) if (t[i] === '\n') line++;
  return line;
};

const extractBalanced = (t, oi, o, c) => {
  const end = t[oi] === o ? scanBalancedBlock(t, oi, o, c, '') : -1;
  return end > oi ? { start: oi, end, body: t.slice(oi + 1, end) } : null;
};

const firstCommaOff = (s) => {
  for (let i = 0, p = 0, b = 0, c = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '(') p++;
    else if (ch === ')') p--;
    else if (ch === '[') b++;
    else if (ch === ']') b--;
    else if (ch === '{') c++;
    else if (ch === '}') c--;
    else if (ch === ',' && !p && !b && !c) return i;
  }
  return -1;
};

const isPrecond = (expr) => {
  const leaf =
    String(expr || '')
      .trim()
      .split('.')
      .pop() || '';
  return Boolean(leaf && leaf !== 'entry' && !QA_NEGATIVE_EVENT_HAD_HAS_RE.test(leaf) && PRECOND_RE.test(leaf));
};

const hasPriorAssert = (pre, expr) => {
  const e = escapeRegExp(expr.trim());
  return [
    `\\bassert(?:\\.ok|\\.equal|\\.strictEqual)?\\s*\\(\\s*${e}\\b`,
    `\\bexpect\\s*\\(\\s*${e}\\s*\\)\\.(?:toBeTruthy|toBe\\s*\\(\\s*true\\s*\\)|toBeDefined)`,
    `\\bif\\s*\\(\\s*!\\s*${e}\\s*\\)\\s*(?:\\{[^}]{0,220}(?:throw|process\\.exit|fail|(?:errors|failures)\\.push|ok\\s*:\\s*false)|(?:throw|process\\.exit|fail))`,
  ].some((p) => new RegExp(p).test(pre));
};

const scanRe = (str, re, fn) => {
  re.lastIndex = 0;
  for (let m; (m = re.exec(str)) !== null;) fn(m);
};

function collectShotHelpers(noStr, keepStr) {
  const [helpers, seen, rawRe, strRe] = [
    [],
    new Set(),
    new RegExp(SHOT_CALL_RE.source, 'i'),
    new RegExp(SHOT_STR_RE.source, 'i'),
  ];
  for (const re of [
    /(?:^|[;\n{,])\s*(?:(?:export|static)\s+)?(?:async\s+)?(?:function\s+([A-Za-z_$]\w*)\s*\([^)]*\)|([A-Za-z_$]\w*)\s*\([^)\n]*\))\s*\{/gm,
    /(?:^|[;\n{,])\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$]\w*)\s*=\s*(?:async\s*)?(?:(?:\([^)]*\)|[A-Za-z_$]\w*)\s*=>|function(?:\s+[A-Za-z_$]\w*)?\s*\([^)]*\))\s*\{/gm,
  ]) {
    scanRe(noStr, re, (m) => {
      const [name, oi] = [m[1] || m[2], m.index + m[0].length - 1];
      if (!name || CTRL_KW.has(name) || seen.has(oi)) return;
      seen.add(oi);
      const blk = extractBalanced(noStr, oi, '{', '}');
      if (!blk) return;
      const [bNo, bKeep] = [noStr.slice(blk.start, blk.end + 1), keepStr.slice(blk.start, blk.end + 1)];
      if (!rawRe.test(bNo) && !strRe.test(bKeep)) return;
      const loop = /\b(?:for|while)\s*\(/.test(bNo);
      const named = /(?:shot|screen|snap|capture)/i.test(name) && bNo.length <= 1200 && (!loop || bNo.length <= 600);
      const short =
        bNo.length <= 600 &&
        !loop &&
        bNo.split('\n').filter((l) => l.trim()).length <= 15 &&
        !/\b(?:page\.goto|browser\.newPage|chromium\.launch)\b/i.test(bKeep);
      if (named || short) helpers.push({ name, declStart: m.index, bodyEnd: blk.end });
    });
  }
  return helpers;
}

function matchFailIf(pre) {
  let last = null;
  scanRe(pre, /\bif\s*\(/g, (m) => (last = m));
  const par = last && extractBalanced(pre, last.index + last[0].length - 1, '(', ')');
  if (!par) return false;
  const after = pre.slice(par.end + 1);
  return !/^\s*\{/.test(after) && !after.includes(';') && FAIL_COND_RE.test(par.body);
}

function inFailOnlyBranch(noStr, off) {
  const pre = noStr.slice(Math.max(0, off - 800), off);
  const ls = pre.lastIndexOf('\n');
  const cur = pre.slice(ls + 1);
  if (/\?\s*null\s*:\s*[^;\n]*$/.test(cur)) return true;
  const stmt = cur.slice(cur.lastIndexOf(';') + 1);
  if (matchFailIf(stmt)) return true;
  if (ls > 0 && !cur.includes(';') && !/\bif\s*\(/.test(stmt)) {
    for (const pl of pre.slice(0, ls).split('\n').reverse()) {
      const t = pl.trim();
      if (!t) continue;
      if (t.endsWith(')') && matchFailIf(t)) return true;
      break;
    }
  }
  for (let i = pre.length - 1, d = 0; i >= 0; i--) {
    if (pre[i] === '}') d++;
    else if (pre[i] === '{') {
      if (d > 0) d--;
      else {
        const hdr = pre.slice(Math.max(0, i - 160), i).trim();
        if (/\bcatch\s*(?:\([^)]*\))?\s*$/.test(hdr) || (hdr.endsWith(')') && matchFailIf(hdr))) return true;
        if (!/\btry\s*$/.test(hdr)) return false;
      }
    }
  }
  return false;
}

const lstatSafe = (p) => {
  try {
    return existsSync(p) ? lstatSync(p) : null;
  } catch {
    return null;
  }
};

function discoverScripts(projectDir) {
  const [root, found, seen] = [resolve(projectDir), [], new Set()];
  const add = (abs) => {
    const lst = lstatSafe(abs);
    if (!lst || lst.isSymbolicLink() || !lst.isFile()) return;
    const k = normalizePathKey(abs);
    if (!seen.has(k)) (seen.add(k), found.push(abs));
  };
  const walk = (dir, d, fn) => {
    if (d > 3 || !existsSync(dir)) return;
    try {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        if (e.name === 'node_modules' || e.name === '.audit' || e.name === '.git') continue;
        const full = join(dir, e.name);
        const lst = lstatSafe(full);
        if (!lst || lst.isSymbolicLink()) continue;
        if (lst.isDirectory()) walk(full, d + 1, fn);
        else if (lst.isFile() && fn(e.name)) add(full);
      }
    } catch {}
  };
  const sb = join(root, '.agents', 'skills');
  if (existsSync(sb)) {
    try {
      for (const d of readdirSync(sb, { withFileTypes: true })) {
        if (!d.isDirectory() || !d.name.startsWith('verify-')) continue;
        const sd = join(sb, d.name);
        walk(sd, 0, (n) => /\.(?:mjs|js|cjs|ts)$/i.test(n));
        const md = join(sd, 'SKILL.md');
        if (!existsSync(md)) continue;
        for (const m of readFileSync(md, 'utf8').matchAll(/`([^`]+)`/g))
          for (const r of m[1].matchAll(/(?:^|[\s"'=])((?:\.\.?\/)?[A-Za-z0-9_./-]+\.(?:mjs|js|cjs|ts))\b/g)) {
            const c = r[1].replace(/^\.\//, '');
            add(existsSync(resolve(root, c)) ? resolve(root, c) : resolve(sd, c));
          }
      }
    } catch {}
  }
  for (const sub of ['scripts', 'tests']) walk(join(root, sub), 0, (n) => VERIFY_FILE_RE.test(n));
  return found.sort();
}

function lintScriptContent(source, code, maxIter, { activeProfiles = null } = {}) {
  const violations = [];
  const [noStr, keepStr] = [stripJsCommentsPreserveLines(code, true), stripJsCommentsPreserveLines(code, false)];
  const lines = noStr.split('\n');
  const ln = (i, s = noStr) => offsetToLine(s, i);
  const blkOf = (m, o = '{', c = '}') => extractBalanced(noStr, m.index + m[0].length - 1, o, c);
  const ctxOf = (line, a, b) => lines.slice(Math.max(0, line - a), Math.min(lines.length, line + b)).join('\n');
  const addLine = (codeId, subcode, line, evidence) =>
    violations.push({
      code: codeId,
      subcode,
      source,
      location: `line:${line}`,
      message: subcode,
      fixHint: codeId,
      evidence,
    });
  const addAt = (codeId, subcode, off, evidence = {}, txt = noStr) => {
    const line = ln(off, txt);
    addLine(codeId, subcode, line, { ...evidence, line });
  };
  scanRe(noStr, /\bif\s*\(\s*([A-Za-z_$][\w$.]*)\s*&&\s*!\s*([A-Za-z_$][\w$.]*)\s*\)/g, (m) => {
    if (isPrecond(m[1]) && !hasPriorAssert(noStr.slice(0, m.index), m[1]))
      addAt('CONDITIONAL_SKIP_FAKE_GREEN', 'CONJUNCTIVE_PRECONDITION_GUARD', m.index, {
        preconditionVar: m[1],
        checkedVar: m[2],
      });
  });
  scanRe(noStr, /\bif\s*\(\s*([A-Za-z_$][\w$.]*)\s*\)\s*\{/g, (m) => {
    if (!isPrecond(m[1])) return;
    const blk = blkOf(m);
    if (!blk || /^else\b/.test(noStr.slice(blk.end + 1).trimStart())) return;
    if (
      !/\b(?:assert(?:\.\w+)?|expect|fail|(?:errors|failures|violations)\.push|(?:passed|ok|status)\s*=|verify|check)\b/.test(
        blk.body,
      )
    )
      return;
    if (!hasPriorAssert(noStr.slice(0, m.index), m[1]))
      addAt('CONDITIONAL_SKIP_FAKE_GREEN', 'UNGUARDED_IF_WITHOUT_ELSE_ASSERT', m.index, { preconditionVar: m[1] });
  });
  scanRe(noStr, /\bif\s*\(\s*([A-Za-z_$]\w*)\s*(>=|>|===|==)\s*(\d+)\s*\)\s*(?:(\{)|(break\b))/g, (m) => {
    const rawN = +m[3];
    if ((m[2] === '>' ? rawN + 1 : rawN) > maxIter) return;
    if (m[4] === '{') {
      const blk = blkOf(m);
      if (!blk || !/\bbreak\b/.test(blk.body)) return;
    }
    const line = ln(m.index);
    const ctx = ctxOf(line, 26, 25);
    if (/\b(?:for|while)\s*\(/.test(ctx) && ASYNC_CTX_RE.test(ctx))
      addLine('EARLY_BREAK_SAMPLING', 'TINY_ITERATION_HARD_BREAK', line, {
        iterVar: m[1],
        operator: m[2],
        threshold: rawN,
        maxEarlyBreakIter: maxIter,
        line,
      });
  });
  scanRe(
    noStr,
    /\bfor\s*\(\s*(?:let|var)\s+([A-Za-z_$]\w*)\s*=\s*0\s*;\s*\1\s*(<|<=)\s*(\d+)\s*;\s*(?:\1\+\+|\+\+\1|\1\s*\+=\s*1)\s*\)\s*\{/g,
    (m) => {
      const iters = m[2] === '<=' ? +m[3] + 1 : +m[3];
      if (iters < 1 || iters > maxIter) return;
      const blk = blkOf(m);
      const sm =
        blk &&
        (/\b(?:sleep|wait|delay|waitForTimeout)\s*\(\s*(\d+)\s*\)/.exec(blk.body) ||
          /\bsetTimeout\s*\([^,]+,\s*(\d+)\s*\)/.exec(blk.body));
      const sleepMs = sm ? +sm[1] : 0;
      if (!(sleepMs > 0 && sleepMs <= 250)) return;
      const line = ln(m.index);
      const ctx = ctxOf(line, 12, 20);
      if (
        !/\b(?:Date\.now|performance\.now|deadline)\b/.test(ctx) &&
        (ASYNC_CTX_RE.test(ctx) || iters * sleepMs <= 250)
      )
        addLine('EARLY_BREAK_SAMPLING', 'SHORT_FIXED_POLL_LOOP', line, {
          iterations: iters,
          sleepMs,
          totalWindowMs: iters * sleepMs,
          line,
        });
    },
  );
  const negNet = [];
  for (const re of [
    /\bassert(?:\.(?:equal|strictEqual)\s*\(\s*([^,\n)]+?)\s*,\s*0|(?:\.ok)?\s*\(\s*([^,\n)]+?)\s*(?:<=|<|===|==)\s*\d+)\s*[,)]/g,
    /\bexpect\s*\(\s*([^)\n]+?)\s*\)\.(?:(?:toBe|toEqual)\s*\(\s*0\s*\)|(?:toBeLessThanOrEqual|toBeLessThan)\s*\(\s*\d+\s*\))/g,
    /\bif\s*\(\s*([A-Za-z0-9_$.]+)\s*(?:>|>=|!==|!=)\s*\d+\s*\)\s*(?:\{[^}]{0,220}(?:throw|fail|push|process\.exit)|(?:throw|fail|process\.exit))/g,
  ])
    scanRe(noStr, re, (m) => {
      const expr = (m[1] || m[2] || '').trim();
      if (SL_NET_NEG_RE.test(expr)) negNet.push({ expr, line: ln(m.index) });
    });
  if (negNet.length) {
    const p = SL_NET_POS_RE.source;
    const hasPos = [
      `\\bassert(?:\\.ok)?\\s*\\([^;\\n]*(?:${p}[^;\\n]*(?:>\\s*0|>=\\s*1|!==?\\s*0)|(?:0\\s*<|1\\s*<=)[^;\\n]*${p})`,
      `\\bexpect\\s*\\([^)\\n]*${p}[^)\\n]*\\)\\.(?:toBeGreaterThan(?:OrEqual)?\\s*\\(\\s*[01]\\s*\\)|not\\.toBe\\s*\\(\\s*0\\s*\\))`,
      `\\bif\\s*\\([^)\\n]*${p}[^)\\n]*(?:<=\\s*0|===?\\s*0|<\\s*1)\\s*\\)[^;\\n]*(?:\\{[^}]{0,220}(?:throw|fail|push|process\\.exit|ok\\s*:\\s*false)|(?:throw|fail|process\\.exit))`,
    ].some((pat) => new RegExp(pat).test(noStr));
    if (!hasPos)
      addLine('BLIND_NEGATIVE_NETWORK_ASSERTION', 'MISSING_POSITIVE_OBSERVED_ASSERT', negNet[0].line, {
        negativeAssertions: negNet.slice(0, 5),
        line: negNet[0].line,
      });
  }
  const seenEx = new Set();
  scanRe(noStr, EX_ASSIGN_RE, (m) => {
    const line = ln(m.index);
    seenEx.add(line);
    addLine('FAKE_GREEN_EXEMPTION_BACKDOOR', 'EXEMPTION_DEFAULT_TRUE', line, { flagName: m[1], line });
  });
  scanRe(noStr, EX_GUARD_RE, (m) => {
    const line = ln(m.index);
    if (
      !seenEx.has(line) &&
      /\b(?:assert|expect|throw|fail|errors?|failures|violations|skip|continue|return|pass|ok|mask|headless)\b/i.test(
        ctxOf(line, 2, 8),
      )
    ) {
      seenEx.add(line);
      addLine('FAKE_GREEN_EXEMPTION_BACKDOOR', 'EXEMPTION_BRANCH_BYPASS', line, { flagName: m[1] || m[2], line });
    }
  });
  scanRe(
    noStr,
    /\b(?:assert(?:\.ok)?\s*\(\s*true\s*[,)]|expect\s*\(\s*(true|false)\s*\)\.(?:toBe|toEqual)\s*\(\s*\1\s*\))/g,
    (m) => addAt('TAUTOLOGICAL_OR_DEAD_ASSERTION', 'CONSTANT_TRUTH_ASSERTION', m.index, { snippet: m[0].slice(0, 60) }),
  );
  scanRe(noStr, /\bif\s*\(\s*(?:false|0)\s*\)\s*\{/g, (m) => {
    const blk = blkOf(m);
    if (blk && /\b(?:assert(?:\.\w+)?|expect|throw|fail|process\.exit)\b/.test(blk.body))
      addAt('TAUTOLOGICAL_OR_DEAD_ASSERTION', 'DEAD_BRANCH_ASSERTION', m.index);
  });
  scanRe(
    noStr,
    /\b(?:assert(?:\.ok)?\s*\(\s*([A-Za-z_$][\w$.]*)\s*(?:===|==|<=|>=)\s*\1(?![\w$.])|assert\.(?:equal|strictEqual|deepEqual|deepStrictEqual)\s*\(\s*([A-Za-z_$][\w$.]*)\s*,\s*\2\s*[,)]|expect\s*\(\s*([A-Za-z_$][\w$.]*)\s*\)\.(?:toBe|toEqual|toStrictEqual|toBeLessThanOrEqual|toBeGreaterThanOrEqual)\s*\(\s*\3\s*\))/g,
    (m) =>
      addAt('TAUTOLOGICAL_OR_DEAD_ASSERTION', 'SELF_COMPARISON_ASSERTION', m.index, { ident: m[1] || m[2] || m[3] }),
  );
  if (activeProfiles?.enabled)
    activeProfiles.scanVerifyScript({ codeNoStr: noStr, source, offsetToLineNumber: offsetToLine, violations });
  const guiSigs = [
    ...new Set([...keepStr.matchAll(new RegExp(GUI_SIG_RE.source, 'gi'))].map((m) => m[0].toLowerCase())),
  ];
  if (guiSigs.length) {
    for (const [re, sub] of [
      [/\bheadless\s*:\s*(?:true|['"]new['"])/g, 'HEADLESS_OPTION_ENABLED'],
      [/--headless\b|-WindowStyle\s+Hidden\b/gi, 'HEADLESS_CLI_FLAG'],
    ])
      scanRe(keepStr, re, (m) =>
        addAt('GUI_BLIND_HEADLESS_OR_HIDDEN_LAUNCH', sub, m.index, { snippet: m[0].slice(0, 80) }, keepStr),
      );
    scanRe(noStr, /\bnew\s+BrowserWindow\s*\(\s*\{/g, (m) => {
      const blk = blkOf(m);
      if (blk && /\bshow\s*:\s*false\b/.test(blk.body))
        addAt('GUI_BLIND_HEADLESS_OR_HIDDEN_LAUNCH', 'BROWSER_WINDOW_SHOW_FALSE', m.index, {
          snippet: keepStr.slice(m.index, Math.min(blk.end + 1, m.index + 80)),
        });
    });
    scanRe(noStr, /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(/g, (m) => {
      const cb = blkOf(m, '(', ')');
      if (!cb || !/\bwindowsHide\s*:\s*true\b/.test(cb.body)) return;
      const keepArgs = keepStr.slice(cb.start + 1, cb.end);
      const co = firstCommaOff(cb.body);
      const exe = (co >= 0 ? keepArgs.slice(0, co) : keepArgs).trim();
      if (
        /\b(?:appExe|desktopExe|guiExe|binaryPath|exePath|appBinary|appPath|clientExe)\b/i.test(exe) ||
        (/\.exe['"`]\s*$/i.test(exe) &&
          !/\b(?:node|cmd|powershell|pwsh|git|cargo|python3?|npm|npx|adb)\.exe/i.test(exe))
      )
        addAt('GUI_BLIND_HEADLESS_OR_HIDDEN_LAUNCH', 'GUI_SPAWN_WINDOWS_HIDE_TRUE', m.index, {
          exeExpr: exe.slice(0, 80),
        });
    });
    const [effLines, isDrv, helpers, shots, seenOff] = [
      lines.filter((l) => l.trim()).length,
      GUI_DRV_RE.test(keepStr),
      collectShotHelpers(noStr, keepStr),
      [],
      new Set(),
    ];
    const inDef = (o) => helpers.some((h) => o >= h.declStart && o <= h.bodyEnd);
    const rec = (o, snippet) =>
      !seenOff.has(o) && (seenOff.add(o), shots.push({ line: ln(o), snippet, failOnly: inFailOnlyBranch(noStr, o) }));
    for (const [s, re] of [
      [noStr, new RegExp(SHOT_CALL_RE.source, 'gi')],
      [keepStr, new RegExp(SHOT_STR_RE.source, 'gi')],
    ])
      scanRe(s, re, (m) => !inDef(m.index) && rec(m.index, m[0]));
    for (const hn of [...new Set(helpers.map((h) => h.name))]) {
      scanRe(noStr, new RegExp(`(?:\\.|^|[^\\w$])(${escapeRegExp(hn)})\\s*\\(`, 'gm'), (m) => {
        const no = m.index + m[0].indexOf(m[1]);
        if (inDef(no) || /\bfunction\s+$/.test(noStr.slice(Math.max(0, no - 24), no))) return;
        const par = blkOf(m, '(', ')');
        if (
          !par ||
          !noStr
            .slice(par.end + 1, par.end + 16)
            .trimStart()
            .startsWith('{')
        )
          rec(no, `${hn}(`);
      });
    }
    const baseEv = { effectiveCodeLines: effLines, guiSignals: guiSigs.slice(0, 6) };
    if (shots.length && shots.every((c) => c.failOnly))
      addLine('FAIL_ONLY_SCREENSHOT_BLIND_PASS', 'SCREENSHOT_ONLY_ON_FAILURE_BRANCH', shots[0].line, {
        screenshotCalls: shots.map(({ line, snippet }) => ({ line, snippet })),
      });
    else if (!shots.length && effLines >= 40 && isDrv)
      addLine('FAIL_ONLY_SCREENSHOT_BLIND_PASS', 'ZERO_SCREENSHOT_CALLS_IN_GUI_SCRIPT', 1, baseEv);
    if (effLines >= 40 && isDrv && !CONTENT_CHK_RE.test(keepStr))
      addLine('GUI_SCRIPT_MISSING_CONTENT_INTEGRITY_CHECK', 'NO_VISIBLE_TEXT_OR_MOJIBAKE_AUDIT', 1, baseEv);
  }
  return violations;
}

export function scanVerifyScriptsForFakeGreen(projectDirOrOpts = {}, options = {}) {
  const opts =
    typeof projectDirOrOpts === 'string'
      ? { projectDir: projectDirOrOpts, ...options }
      : isPlainObject(projectDirOrOpts)
        ? projectDirOrOpts
        : {};
  const [projectDir, maxIter, targets, seen] = [
    typeof opts.projectDir === 'string' ? opts.projectDir : '',
    Number.isInteger(opts.maxEarlyBreakIter) ? opts.maxEarlyBreakIter : 5,
    [],
    new Set(),
  ];
  const pushFile = (p) => {
    const t = String(p || '').trim();
    if (!t) return;
    let abs = isAbsolute(t) ? resolve(t) : projectDir ? resolve(projectDir, t) : resolve(t);
    if (!existsSync(abs) && projectDir && !isAbsolute(t)) abs = resolve(t);
    const k = normalizePathKey(abs);
    if (!seen.has(k) && existsSync(abs)) {
      seen.add(k);
      targets.push({
        source: projectDir ? relative(resolve(projectDir), abs).replace(/\\/g, '/') : abs,
        code: readFileSync(abs, 'utf8'),
      });
    }
  };
  if (projectDir) discoverScripts(projectDir).forEach(pushFile);
  (Array.isArray(opts.scriptPaths) ? opts.scriptPaths : []).forEach(pushFile);
  (Array.isArray(opts.inlineSources) ? opts.inlineSources : []).forEach((it, i) => {
    if (typeof it === 'string') targets.push({ source: `inline-script-${i}`, code: it });
    else if (isPlainObject(it) && typeof it.code === 'string')
      targets.push({ source: it.source || `inline-script-${i}`, code: it.code });
  });
  const activeProfiles = resolveActiveProfiles({ projectDir, options: opts });
  const [violations, scannedScripts] = [[], []];
  for (const t of targets)
    (scannedScripts.push(t.source),
      violations.push(...lintScriptContent(t.source, t.code, maxIter, { activeProfiles })));
  const summaryByCode = {};
  for (const v of violations) summaryByCode[v.code] = (summaryByCode[v.code] || 0) + 1;
  return {
    ok: !violations.length,
    code: violations.length ? 'VERIFY_SCRIPT_FAKE_GREEN_RISK' : 'OK',
    scannedCount: targets.length,
    scannedScripts,
    violationCount: violations.length,
    violations,
    summaryByCode,
  };
}

export const toList = (v) =>
  typeof v === 'string'
    ? v.trim()
      ? [v.trim()]
      : []
    : Array.isArray(v)
      ? v.map((x) => String(x || '').trim()).filter(Boolean)
      : [];

export function scanBalancedBlock(text, startIdx, openCh, closeCh, quoteChars = '"\'`') {
  let d = 0;
  let q = '';
  for (let i = startIdx; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '\\') i++;
      else if (c === q) q = '';
    } else if (quoteChars.includes(c)) q = c;
    else if (c === openCh) d++;
    else if (c === closeCh && --d === 0) return i;
  }
  return -1;
}
