export const QA_CORRUPTION_SKIP_KEYS = new Set([
  'integritySig',
  'sha256',
  'manifestSha256',
  'treeDigest',
  'hash',
  'digest',
  'signature',
  'base64',
  'dataUri',
  'command',
  'cmd',
  'execCommand',
  'verifyCommand',
  'commands',
  'args',
  'verifyArgs',
  'rawStdout',
  'rawStderr',
  'stack',
  'source',
  'path',
  'absPath',
  'relPath',
  'filePath',
  'reportPath',
  'qaReportPath',
  'qaReportPaths',
  'shot',
  'screenshot',
  'screenshotPath',
  'imagePath',
  'capturePath',
  'pngPath',
  'apkPath',
]);

export const QA_UI_TEXT_FIELD_RE =
  /^(?:renderedText|visibleText|uiText|textSample|headerText|symbolName|windowTitle|title|label|caption|displayText|renderedTextSamples|visibleTexts|uiTextSamples|uiTextChecks|capturedTexts|ocrTexts|text|texts)$/i;

export const CLASSIC_MOJIBAKE_RE = /(?:锟斤拷|烫烫烫|屯屯屯|锘؟|锘挎)/;
const CONTROL_CHAR_CORRUPTION_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;
const UI_PLACEHOLDER_CORRUPTION_RE = /\b(?:NaN|Infinity|-Infinity|undefined)\b|\[object\s+[A-Z][A-Za-z0-9_]*\]/;

const CP1252_EXTRA_BYTE_MAP = new Map([
  [0x20ac, 0x80],
  [0x201a, 0x82],
  [0x0192, 0x83],
  [0x201e, 0x84],
  [0x2026, 0x85],
  [0x2020, 0x86],
  [0x2021, 0x87],
  [0x02c6, 0x88],
  [0x2030, 0x89],
  [0x0160, 0x8a],
  [0x2039, 0x8b],
  [0x0152, 0x8c],
  [0x017d, 0x8e],
  [0x2018, 0x91],
  [0x2019, 0x92],
  [0x201c, 0x93],
  [0x201d, 0x94],
  [0x2022, 0x95],
  [0x2013, 0x96],
  [0x2014, 0x97],
  [0x02dc, 0x98],
  [0x2122, 0x99],
  [0x0161, 0x9a],
  [0x203a, 0x9b],
  [0x0153, 0x9c],
  [0x017e, 0x9e],
  [0x0178, 0x9f],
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
  // WHATWG GBK 单字节 0x80 解码为 €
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
    const isCjkPunct =
      (cp >= 0x3000 && cp <= 0x303f) ||
      (cp >= 0xff00 && cp <= 0xffef) ||
      cp === 0x2014 ||
      cp === 0x2026 ||
      cp === 0x2018 ||
      cp === 0x2019 ||
      cp === 0x201c ||
      cp === 0x201d;
    if (!isAscii && !isCjk && !isCjkPunct) return false;
  }
  return true;
}

function detectLatin1Mojibake(text) {
  const re =
    /[\u0080-\u00FF\u20AC\u201A\u0192\u201E\u2026\u2020\u2021\u02C6\u2030\u0160\u2039\u0152\u017D\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u02DC\u2122\u0161\u203A\u0153\u017E\u0178]{2,}/g;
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
      if (
        recovered &&
        recovered !== seg &&
        /[\u4E00-\u9FFF\u3040-\u30FF\uAC00-\uD7AF\u3000-\u303F\uFF00-\uFFEF]/.test(recovered)
      ) {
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
      mapped.push(gbkMap.get(seg.charCodeAt(i)) || null);
    }

    let runStart = 0;
    while (runStart < mapped.length) {
      if (!mapped[runStart]) {
        runStart++;
        continue;
      }
      let runEnd = runStart;
      while (runEnd < mapped.length && mapped[runEnd]) runEnd++;

      if (runEnd - runStart >= 2) {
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
            if (!recovered || recovered === origSub || !isValidRecoveredChineseText(recovered)) continue;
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
            if (
              recCjkCount >= 2 &&
              charLen >= recCjkCount * 1.35 &&
              recLevel1Count >= Math.ceil(recCjkCount * 0.5)
            ) {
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

function scanSingleText(text, isUiTextField) {
  const s = typeof text === 'string' ? text : '';
  if (!s) return [];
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

  return findings;
}

export function detectTextCorruption(texts, options = {}) {
  const isUiTextField = Boolean(options?.isUiTextField);
  if (!Array.isArray(texts)) {
    const s = typeof texts === 'string' ? texts : '';
    const findings = scanSingleText(s, isUiTextField);
    const checkedCount = s ? 1 : 0;
    const garbledCount = findings.length > 0 ? 1 : 0;
    const samples = findings.length > 0 ? [s.slice(0, 80)] : [];
    return {
      ok: findings.length === 0,
      checkedCount,
      garbledCount,
      samples,
      findings,
    };
  }

  let checkedCount = 0;
  let garbledCount = 0;
  const samples = [];
  const findings = [];

  for (let i = 0; i < texts.length; i++) {
    const item = texts[i];
    if (typeof item !== 'string' || !item) continue;
    checkedCount++;
    const itemFindings = scanSingleText(item, isUiTextField);
    if (itemFindings.length > 0) {
      garbledCount++;
      if (samples.length < 20) samples.push(item.slice(0, 80));
      for (const f of itemFindings) {
        findings.push({ index: i, ...f });
      }
    }
  }

  return {
    ok: findings.length === 0,
    checkedCount,
    garbledCount,
    samples,
    findings,
  };
}
