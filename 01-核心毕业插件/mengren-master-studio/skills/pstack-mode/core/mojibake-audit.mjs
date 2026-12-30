import { toSet } from './fs-safety.mjs';

export const QA_CORRUPTION_SKIP_KEYS = toSet(
  'integritySig sha256 manifestSha256 treeDigest hash digest signature base64 dataUri command cmd execCommand verifyCommand commands args verifyArgs rawStdout rawStderr stack source path absPath relPath filePath reportPath qaReportPath qaReportPaths shot screenshot screenshotPath imagePath capturePath pngPath apkPath',
);
export const QA_UI_TEXT_FIELD_RE =
  /^(?:renderedText|visibleText|uiText|textSample|headerText|windowTitle|title|label|caption|displayText|renderedTextSamples|visibleTexts|uiTextSamples|uiTextChecks|capturedTexts|ocrTexts|texts?)$/i;
export const CLASSIC_MOJIBAKE_RE = /(?:锟斤拷|烫烫烫|屯屯屯|锘؟|锘挎)/;

const CTRL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;
const PH_RE = /\b(?:NaN|Infinity|-Infinity|undefined)\b|\[object\s+[A-Z][A-Za-z0-9_]*\]/;
const VALID_CJK_RE = /^[\x20-\x7e\u4e00-\u9fff\u3000-\u303f\uff00-\uffef\u2014\u2026\u2018\u2019\u201c\u201d]*$/;
const CP1252 =
  '\u20ac\0\u201a\u0192\u201e\u2026\u2020\u2021\u02c6\u2030\u0160\u2039\u0152\0\u017d\0\0\u2018\u2019\u201c\u201d\u2022\u2013\u2014\u02dc\u2122\u0161\u203a\u0153\0\u017e\u0178';
const CP1252_MAP = new Map(
  [...CP1252].map((c, i) => (c !== '\0' ? [c.charCodeAt(0), 0x80 + i] : null)).filter(Boolean),
);
const LATIN1_RE = new RegExp(`[\\u0080-\\u00FF${CP1252.replace(/\0/g, '')}]{2,}`, 'g');
let gbkCache = null;
let utf8Dec = null;
const getDec = () => (utf8Dec ||= new TextDecoder('utf-8', { fatal: true }));

function getGbkMap() {
  if (gbkCache) return gbkCache;
  const map = new Map([[0x20ac, { bytes: [0x80], l1: false }]]);
  const pairs = [];
  const raw = [];
  for (let a = 0x81; a <= 0xfe; a++)
    for (let b = 0x40; b <= 0xfe; b++)
      if (b !== 0x7f) {
        pairs.push([a, b]);
        raw.push(a, b, 0x0a);
      }
  const dec = new TextDecoder('gbk').decode(Uint8Array.from(raw)).split('\n');
  for (let i = 0; i < pairs.length && i < dec.length; i++) {
    const ch = dec[i];
    if (ch?.length !== 1) continue;
    const cp = ch.codePointAt(0);
    if (cp === 0xfffd || map.has(cp)) continue;
    const [b1, b2] = pairs[i];
    map.set(cp, {
      bytes: [b1, b2],
      l1: b1 >= 0xb0 && b1 <= 0xd7 && b2 >= 0xa1 && b2 <= 0xfe && !(b1 === 0xd7 && b2 >= 0xfa),
    });
  }
  return (gbkCache = map);
}

function detectLatin1(text) {
  LATIN1_RE.lastIndex = 0;
  const dec = getDec();
  for (let m; (m = LATIN1_RE.exec(text));) {
    const seg = m[0];
    const bytes = [];
    let ok = true;
    for (let i = 0; i < seg.length; i++) {
      const cp = seg.charCodeAt(i);
      const b = cp <= 0xff ? cp : CP1252_MAP.get(cp);
      if (b === undefined) {
        ok = false;
        break;
      }
      bytes.push(b);
    }
    if (!ok || bytes.length < 2) continue;
    try {
      const rec = dec.decode(Uint8Array.from(bytes));
      if (rec && rec !== seg && /[\u4E00-\u9FFF\u3040-\u30FF\uAC00-\uD7AF\u3000-\u303F\uFF00-\uFFEF]/.test(rec))
        return { snippet: seg.slice(0, 40), recoveredPreview: rec.slice(0, 40) };
    } catch {}
  }
  return null;
}

function detectGbk(text) {
  const gm = getGbkMap();
  const dec = getDec();
  for (const m of text.matchAll(/[^\x00-\x7F]{2,}/g)) {
    const seg = m[0];
    const mapped = Array.from(seg, (ch) => gm.get(ch.charCodeAt(0)) || null);
    for (let rs = 0; rs < mapped.length;) {
      if (!mapped[rs]) {
        rs++;
        continue;
      }
      let re = rs;
      while (re < mapped.length && mapped[re]) re++;
      if (re - rs >= 2)
        for (let s = rs; s <= re - 2; s++) {
          const buf = [];
          let nonL1 = false;
          for (let e = s; e < Math.min(re, s + 18); e++) {
            buf.push(...mapped[e].bytes);
            if (!mapped[e].l1) nonL1 = true;
            const cl = e - s + 1;
            if (cl < 2 || !nonL1 || (buf.length % 3 !== 0 && buf.length < 6)) continue;
            let rec;
            try {
              rec = dec.decode(Uint8Array.from(buf));
            } catch {
              continue;
            }
            const sub = seg.slice(s, e + 1);
            if (!rec || rec === sub || !VALID_CJK_RE.test(rec)) continue;
            let cjk = 0;
            let l1 = 0;
            for (let k = 0; k < rec.length; k++) {
              const cp = rec.charCodeAt(k);
              if (cp >= 0x4e00 && cp <= 0x9fff) {
                cjk++;
                if (gm.get(cp)?.l1) l1++;
              }
            }
            if (cjk >= 2 && cl >= cjk * 1.35 && l1 >= Math.ceil(cjk * 0.5))
              return { snippet: sub.slice(0, 40), recoveredPreview: rec.slice(0, 40) };
          }
        }
      rs = re + 1;
    }
  }
  return null;
}

function scanOne(s, isUi) {
  if (!s) return [];
  const out = [];
  const add = (code, snippet, ex) => out.push({ code, snippet, ...ex });
  const rIdx = s.indexOf('\uFFFD');
  if (rIdx >= 0) add('UNICODE_REPLACEMENT_CHAR', s.slice(Math.max(0, rIdx - 8), rIdx + 16));
  const cm = CTRL_RE.exec(s);
  if (cm || !s.isWellFormed())
    add('CONTROL_CHAR_CORRUPTION', cm ? `charCode=0x${cm[0].charCodeAt(0).toString(16)}` : 'unpaired-surrogate');
  const cl = CLASSIC_MOJIBAKE_RE.exec(s);
  if (cl) add('MOJIBAKE_CLASSIC_SIGNATURE', cl[0]);
  const l1 = detectLatin1(s);
  if (l1) add('MOJIBAKE_UTF8_AS_LATIN1', l1.snippet, { recoveredPreview: l1.recoveredPreview });
  const gbk = detectGbk(s);
  if (gbk) add('MOJIBAKE_UTF8_AS_GBK', gbk.snippet, { recoveredPreview: gbk.recoveredPreview });
  if (isUi) {
    const t = s.trim();
    const pm = PH_RE.exec(t);
    if (pm || t === 'null') add('RENDERED_PLACEHOLDER_CORRUPTION', pm ? pm[0] : 'null');
  }
  return out;
}

export function detectTextCorruption(texts, options = {}) {
  const isUi = Boolean(options?.isUiTextField);
  const isArr = Array.isArray(texts);
  const list = isArr ? texts : [texts];
  let checkedCount = 0;
  let garbledCount = 0;
  const samples = [];
  const findings = [];
  for (let i = 0; i < list.length; i++) {
    const item = list[i];
    if (typeof item !== 'string' || !item) continue;
    checkedCount++;
    const fs = scanOne(item, isUi);
    if (fs.length) {
      garbledCount++;
      if (samples.length < 20) samples.push(item.slice(0, 80));
      for (const f of fs) findings.push(isArr ? { index: i, ...f } : f);
    }
  }
  return { ok: !findings.length, checkedCount, garbledCount, samples, findings };
}
