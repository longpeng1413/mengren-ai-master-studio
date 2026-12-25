import { existsSync, lstatSync, readdirSync, readFileSync } from 'node:fs';
import { isAbsolute, join, relative, resolve } from 'node:path';
import { escapeRegExp, isPlainObject, normalizePathKey } from './fs-safety.mjs';

const QA_NEGATIVE_EVENT_HAD_HAS_RE =
  /^(?:had|has)(?:Error|Errors|Fail|Failure|Failures|Crash|Crashes|Exception|Exceptions|Leak|Leaks|Timeout|Timeouts|Warn|Warning|Warnings|Conflict|Conflicts|Drift|Drifts|Alert|Alerts|Defect|Defects|Bug|Bugs|Stall|Stalls|Retry|Retries|Fallback|Fallbacks|Overflow|Dropped|Reject|Rejected|Violation|Violations|Blank|Empty|NaN|Null|Undefined|Duplicate|Duplicates|Loop|Storm|Block|Blocked)/i;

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
  'return',
  'case',
  'throw',
  'in',
  'of',
  'typeof',
  'void',
  'delete',
  'new',
  'else',
  'do',
  'yield',
  'await',
]);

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

const EXEMPTION_FLAG_GROUP =
  'allowHeadlessCi|allowHeadless|allowColdMask|allowMask|allowFailure|skipMaskCheck|ignoreFailure|bypassGate|gateBypass|maskExempted|failureExempted|coldMaskExempted|exempt[A-Z][A-Za-z0-9_]*';

const EXEMPTION_ASSIGN_RE = new RegExp(`\\b(${EXEMPTION_FLAG_GROUP})\\s*(?:=|:)\\s*true\\b`, 'g');
const EXEMPTION_GUARD_RE = new RegExp(
  `\\b(?:if\\s*\\([^)\\n]{0,120}\\b(${EXEMPTION_FLAG_GROUP})\\b[^)\\n]{0,120}\\)|!\\s*(${EXEMPTION_FLAG_GROUP})\\s*&&)`,
  'g',
);

export function stripJsCommentsPreserveLines(source, stripStrings = false) {
  const src = String(source ?? '');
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

    if (ch === "'" || ch === '"' || ch === '`') {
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
    new RegExp(
      `\\bif\\s*\\(\\s*!\\s*${esc}\\s*\\)\\s*(?:\\{[^}]{0,220}(?:throw|process\\.exit|fail|errors\\.push|failures\\.push|ok\\s*:\\s*false)|(?:throw|process\\.exit|fail))`,
    ),
  ];
  return reList.some((re) => re.test(prefixCode));
}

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
  while ((m = ifRe.exec(linePrefix)) !== null) lastMatch = m;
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
  while ((m = re.exec(codeKeepStr)) !== null) hits.add(m[0].toLowerCase());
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

function summarizeViolationsByCode(violations) {
  const summary = {};
  for (const v of violations) {
    summary[v.code] = (summary[v.code] || 0) + 1;
  }
  return summary;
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

function lintScriptContent(source, code, maxEarlyBreakIter) {
  const violations = [];
  const codeNoStr = stripJsCommentsPreserveLines(code, true);
  const codeKeepStr = stripJsCommentsPreserveLines(code, false);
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
      source,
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
    if (
      !/\b(?:assert(?:\.\w+)?|expect|fail|errors\.push|failures\.push|violations\.push|passed\s*=|ok\s*=|status\s*=|verify|check)\b/.test(
        block.body,
      )
    ) {
      continue;
    }
    const prefix = codeNoStr.slice(0, im.index);
    if (hasPriorHardPreconditionAssert(prefix, condVar)) continue;
    const lineNo = offsetToLineNumber(codeNoStr, im.index);
    violations.push({
      code: 'CONDITIONAL_SKIP_FAKE_GREEN',
      subcode: 'UNGUARDED_IF_WITHOUT_ELSE_ASSERT',
      source,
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
      source,
      location: `line:${lineNo}`,
      message: `在异步采样/观测循环内检测到极小迭代早退 if (${bm[1]} ${op} ${rawN}) break`,
      fixHint: '删除硬编码早退 break，按完整观测截止时间窗口持续采样后再判定',
      evidence: { iterVar: bm[1], operator: op, threshold: rawN, maxEarlyBreakIter, line: lineNo },
    });
  }

  const shortForRe =
    /\bfor\s*\(\s*(?:let|var)\s+([A-Za-z_$]\w*)\s*=\s*0\s*;\s*\1\s*(<|<=)\s*(\d+)\s*;\s*(?:\1\+\+|\+\+\1|\1\s*\+=\s*1)\s*\)\s*\{/g;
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
      source,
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
      new RegExp(
        `\\bassert(?:\\.ok)?\\s*\\([^;\\n]*${SCRIPT_NET_POS_VAR_RE.source}[^;\\n]*(?:>\\s*0|>=\\s*1|!==\\s*0|!=\\s*0)`,
      ).test(codeNoStr) ||
      new RegExp(
        `\\bassert(?:\\.ok)?\\s*\\([^;\\n]*(?:0\\s*<|1\\s*<=)[^;\\n]*${SCRIPT_NET_POS_VAR_RE.source}`,
      ).test(codeNoStr) ||
      new RegExp(
        `\\bexpect\\s*\\([^)\\n]*${SCRIPT_NET_POS_VAR_RE.source}[^)\\n]*\\)\\.(?:toBeGreaterThan\\s*\\(\\s*0\\s*\\)|toBeGreaterThanOrEqual\\s*\\(\\s*1\\s*\\)|not\\.toBe\\s*\\(\\s*0\\s*\\))`,
      ).test(codeNoStr) ||
      new RegExp(
        `\\bif\\s*\\([^)\\n]*${SCRIPT_NET_POS_VAR_RE.source}[^)\\n]*(?:<=\\s*0|===\\s*0|==\\s*0|<\\s*1)\\s*\\)[^;\\n]*(?:\\{[^}]{0,220}(?:throw|fail|push|process\\.exit|ok\\s*:\\s*false)|(?:throw|fail|process\\.exit))`,
      ).test(codeNoStr);
    if (!hasPositiveAssert) {
      const first = negNetMatches[0];
      violations.push({
        code: 'BLIND_NEGATIVE_NETWORK_ASSERTION',
        subcode: 'MISSING_POSITIVE_OBSERVED_ASSERT',
        source,
        location: `line:${first.line}`,
        message: `存在负向网络/轮询断言 (${first.expr})，但同脚本未断言正向总观测数 > 0`,
        fixHint: '在同一脚本中补充 assert.ok(totalObserved > 0) / assert.ok(totalBackendReqs > 0) 正向探针校验',
        evidence: { negativeAssertions: negNetMatches.slice(0, 5), line: first.line },
      });
    }
  }

  EXEMPTION_ASSIGN_RE.lastIndex = 0;
  let exm;
  const seenExemptionLines = new Set();
  while ((exm = EXEMPTION_ASSIGN_RE.exec(codeNoStr)) !== null) {
    const lineNo = offsetToLineNumber(codeNoStr, exm.index);
    seenExemptionLines.add(lineNo);
    violations.push({
      code: 'FAKE_GREEN_EXEMPTION_BACKDOOR',
      subcode: 'EXEMPTION_DEFAULT_TRUE',
      source,
      location: `line:${lineNo}`,
      message: `检测到放水豁免开关默认启用 (${exm[1]} = true)`,
      fixHint: '删除豁免开关或禁止以默认放行绕过失败断言',
      evidence: { flagName: exm[1], line: lineNo },
    });
  }

  EXEMPTION_GUARD_RE.lastIndex = 0;
  let exg;
  while ((exg = EXEMPTION_GUARD_RE.exec(codeNoStr)) !== null) {
    const flagName = exg[1] || exg[2];
    const lineNo = offsetToLineNumber(codeNoStr, exg.index);
    if (seenExemptionLines.has(lineNo)) continue;
    const ctxSlice = linesNoStr.slice(Math.max(0, lineNo - 2), Math.min(linesNoStr.length, lineNo + 8)).join('\n');
    if (
      !/\b(?:assert|expect|throw|fail|error|errors|failures|violations|skip|continue|return|pass|ok|mask|headless)\b/i.test(
        ctxSlice,
      )
    ) {
      continue;
    }
    seenExemptionLines.add(lineNo);
    violations.push({
      code: 'FAKE_GREEN_EXEMPTION_BACKDOOR',
      subcode: 'EXEMPTION_BRANCH_BYPASS',
      source,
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
      source,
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
        source,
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
      source,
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
      source,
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
        source,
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
          source,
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
          source,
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
        (/\.exe['"`]\s*$/i.test(exeExpr) &&
          !/\b(?:node|cmd|powershell|pwsh|git|cargo|python|python3|npm|npx|adb)\.exe/i.test(exeExpr));
      if (isGuiExeExpr) {
        const lineNo = offsetToLineNumber(codeNoStr, spm.index);
        violations.push({
          code: 'GUI_BLIND_HEADLESS_OR_HIDDEN_LAUNCH',
          subcode: 'GUI_SPAWN_WINDOWS_HIDE_TRUE',
          source,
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
      const escaped = escapeRegExp(helperName);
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
        source,
        location: `line:${shotCalls[0].line}`,
        message: 'GUI 验收脚本仅在失败/异常分支截屏，通过态 0 截屏，无法留下真实界面视觉证据',
        fixHint: '为关键通过态步骤无条件截屏落盘并写入 QA 报告，严禁仅失败时截屏',
        evidence: { screenshotCalls: shotCalls.map((c) => ({ line: c.line, snippet: c.snippet })) },
      });
    } else if (shotCalls.length === 0 && effectiveCodeLines >= 40 && isGuiDriverScript) {
      violations.push({
        code: 'FAIL_ONLY_SCREENSHOT_BLIND_PASS',
        subcode: 'ZERO_SCREENSHOT_CALLS_IN_GUI_SCRIPT',
        source,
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
        source,
        location: 'line:1',
        message: `GUI 驱动验收脚本 (${effectiveCodeLines} 行) 通篇缺少可见文本读取或乱码完整性校验`,
        fixHint: '读取页面/窗口真实渲染文本并校验零乱码（\\uFFFD / GBK乱码 / NaN / undefined），将结果写入 contentIntegrity',
        evidence: { effectiveCodeLines, guiSignals: scriptGuiSignals.slice(0, 6) },
      });
    }
  }

  return violations;
}

export function scanSingleScriptForFakeGreen(filePath, options = {}) {
  const maxEarlyBreakIter = Number.isInteger(options?.maxEarlyBreakIter) ? options.maxEarlyBreakIter : 5;
  const projectDir = typeof options?.projectDir === 'string' ? options.projectDir : '';

  let source = '';
  let code = '';

  if (isPlainObject(filePath) && typeof filePath.code === 'string') {
    source = filePath.source || 'inline-script';
    code = filePath.code;
  } else if (typeof options?.code === 'string') {
    source = typeof filePath === 'string' && filePath.trim() ? filePath.trim() : options.source || 'inline-script';
    code = options.code;
  } else if (typeof filePath === 'string' && filePath.trim()) {
    const trimmed = filePath.trim();
    let abs = isAbsolute(trimmed) ? resolve(trimmed) : projectDir ? resolve(projectDir, trimmed) : resolve(trimmed);
    if (!existsSync(abs) && projectDir && !isAbsolute(trimmed)) abs = resolve(trimmed);
    if (!existsSync(abs)) {
      return {
        ok: false,
        code: 'SCRIPT_NOT_FOUND',
        source: trimmed,
        violationCount: 0,
        violations: [],
        summaryByCode: {},
      };
    }
    source = projectDir ? relative(resolve(projectDir), abs).replace(/\\/g, '/') : abs;
    code = readFileSync(abs, 'utf8');
  } else {
    return {
      ok: true,
      code: 'OK',
      source: '',
      violationCount: 0,
      violations: [],
      summaryByCode: {},
    };
  }

  const violations = lintScriptContent(source, code, maxEarlyBreakIter);
  return {
    ok: violations.length === 0,
    code: violations.length === 0 ? 'OK' : 'VERIFY_SCRIPT_FAKE_GREEN_RISK',
    source,
    violationCount: violations.length,
    violations,
    summaryByCode: summarizeViolationsByCode(violations),
  };
}

export function scanVerifyScriptsForFakeGreen(projectDirOrOpts = {}, options = {}) {
  const opts =
    typeof projectDirOrOpts === 'string'
      ? { projectDir: projectDirOrOpts, ...options }
      : isPlainObject(projectDirOrOpts)
        ? projectDirOrOpts
        : {};

  const projectDir = typeof opts.projectDir === 'string' ? opts.projectDir : '';
  const scriptPaths = Array.isArray(opts.scriptPaths) ? opts.scriptPaths : [];
  const inlineSources = Array.isArray(opts.inlineSources) ? opts.inlineSources : [];
  const maxEarlyBreakIter = Number.isInteger(opts.maxEarlyBreakIter) ? opts.maxEarlyBreakIter : 5;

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
    targets.push({
      source: projectDir ? relative(resolve(projectDir), abs).replace(/\\/g, '/') : abs,
      code: readFileSync(abs, 'utf8'),
    });
  };

  if (projectDir) {
    for (const p of discoverVerifyScriptsForProject(projectDir)) pushFileTarget(p);
  }
  for (const p of scriptPaths) pushFileTarget(p);
  for (let i = 0; i < inlineSources.length; i++) {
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
    violations.push(...lintScriptContent(target.source, target.code, maxEarlyBreakIter));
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
