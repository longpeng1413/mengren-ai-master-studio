import { existsSync, lstatSync, readFileSync, statSync } from 'node:fs';
import { extname, isAbsolute, relative, resolve } from 'node:path';
import { inflateSync } from 'node:zlib';
import { realpathSafe, sha256Buf } from './fs-safety.mjs';

const IMG_EXT_RE = /\.(?:png|jpe?g|webp)$/i;
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_CH = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
const PNG_BITS = { 0: [1, 2, 4, 8, 16], 2: [8, 16], 3: [1, 2, 4, 8], 4: [8, 16], 6: [8, 16] };
const MAX_INF = 64 * 1024 * 1024;
const rnd = (n, d) => Number(n.toFixed(d));
const bad = (reason, extra = {}) => ({ ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', reason, ...extra });
const smallRes = (w, h, mw, mh) => ({
  ok: false,
  code: 'RESOLUTION_TOO_SMALL',
  width: w,
  height: h,
  reason: `${w}x${h}<${mw}x${mh}`,
});

export function isImageFilePath(filePath) {
  return typeof filePath === 'string' && IMG_EXT_RE.test(filePath.trim());
}

function byteEntropy(buf) {
  if (!buf?.length) return 0;
  const cnt = new Uint32Array(256);
  const step = Math.max(1, (buf.length / 16384) | 0);
  let tot = 0;
  for (let i = 0; i < buf.length; i += step) (cnt[buf[i]]++, tot++);
  let e = 0;
  for (let i = 0; i < 256; i++) if (cnt[i]) e -= (cnt[i] / tot) * Math.log2(cnt[i] / tot);
  return e;
}

function checkEntropy(buf, width, height, bppLimit, maxBytes = Infinity, rawBuf = null, extra = {}) {
  const px = width * height;
  const bpp = px > 0 ? buf.length / px : 0;
  const ent = byteEntropy(buf);
  const rawEnt = rawBuf ? byteEntropy(rawBuf) : null;
  const pixelStats = {
    bytesPerPixel: rnd(bpp, 5),
    byteEntropy: rnd(ent, 2),
    ...(rawEnt !== null ? { rawByteEntropy: rnd(rawEnt, 2) } : {}),
    ...extra,
  };
  const deg =
    ent < 3.5 || (rawEnt !== null && rawEnt < 1.5) || (px >= 40000 && buf.length < maxBytes && bpp < bppLimit);
  return deg
    ? { ok: false, code: 'DEGENERATE_SOLID_OR_BLANK_IMAGE', width, height, pixelStats, reason: 'degenerate' }
    : { ok: true, code: 'OK', width, height, pixelStats };
}

function samplePngPx(row, sx, ct, bd, plte, trns) {
  let idx = -1;
  if (bd < 8) {
    const bo = sx * bd;
    const m = (1 << bd) - 1;
    const v = (row[bo >> 3] >> (8 - bd - (bo & 7))) & m;
    if (ct === 3) idx = v;
    else {
      const s = Math.round((v * 255) / m);
      return [s, s, s, 255];
    }
  } else {
    const st = bd >> 3;
    const px = sx * PNG_CH[ct] * st;
    if (ct === 3) idx = row[px];
    else if (ct === 0 || ct === 4) return [row[px], row[px], row[px], ct === 4 ? row[px + st] : 255];
    else return [row[px], row[px + st], row[px + st * 2], ct === 6 ? row[px + st * 3] : 255];
  }
  const ok = plte && idx * 3 + 2 < plte.length;
  return [
    ok ? plte[idx * 3] : 0,
    ok ? plte[idx * 3 + 1] : 0,
    ok ? plte[idx * 3 + 2] : 0,
    trns && idx < trns.length ? trns[idx] : 255,
  ];
}

function unfilterRow(ft, raw, off, stride, bpp, cur, prev) {
  if (ft === 0) return (cur.set(raw.subarray(off, off + stride)), true);
  if (ft < 1 || ft > 4) return false;
  for (let x = 0; x < stride; x++) {
    const a = x >= bpp ? cur[x - bpp] : 0;
    const b = prev[x];
    let pred = ft === 1 ? a : ft === 2 ? b : (a + b) >>> 1;
    if (ft === 4) {
      const c = x >= bpp ? prev[x - bpp] : 0;
      const p = a + b - c;
      const pa = Math.abs(p - a);
      const pb = Math.abs(p - b);
      pred = pa <= pb && pa <= Math.abs(p - c) ? a : pb <= Math.abs(p - c) ? b : c;
    }
    cur[x] = (raw[off + x] + pred) & 0xff;
  }
  return true;
}

function parsePng(buf, minW, minH) {
  let off = 8;
  let w = 0;
  let h = 0;
  let bd = 0;
  let ct = 0;
  let il = 0;
  let ihdr = false;
  let iend = false;
  let plte = null;
  let trns = null;
  const idat = [];

  while (off + 12 <= buf.length) {
    const len = buf.readUInt32BE(off);
    const type = buf.toString('ascii', off + 4, off + 8);
    const ds = off + 8;
    const de = ds + len;
    if (de + 4 > buf.length) return bad(type, { width: w, height: h });
    if (type === 'IHDR') {
      if (len !== 13) return bad('IHDR', { width: w, height: h });
      ihdr = true;
      w = buf.readUInt32BE(ds);
      h = buf.readUInt32BE(ds + 4);
      bd = buf[ds + 8];
      ct = buf[ds + 9];
      il = buf[ds + 12];
    } else if (type === 'PLTE') plte = buf.subarray(ds, de);
    else if (type === 'tRNS') trns = buf.subarray(ds, de);
    else if (type === 'IDAT') idat.push(buf.subarray(ds, de));
    else if (type === 'IEND') {
      iend = true;
      break;
    }
    off = de + 4;
  }

  const wh = { width: w, height: h };
  if (!ihdr || !iend || w <= 0 || h <= 0 || !idat.length) return bad('PNG', wh);
  if (w < minW || h < minH) return smallRes(w, h, minW, minH);
  if (!PNG_BITS[ct]?.includes(bd) || (il !== 0 && il !== 1) || (ct === 3 && !plte)) return bad('IHDR', wh);

  const idatBuf = Buffer.concat(idat);
  const bpx = PNG_CH[ct] * bd;
  const stride = Math.ceil((w * bpx) / 8);
  const rowLen = 1 + stride;
  const expectedRawBytes = h * rowLen;
  if (expectedRawBytes > MAX_INF) {
    return checkEntropy(idatBuf, w, h, 0.005, Infinity, null, {
      bitDepth: bd,
      oversizedPngFallback: true,
      expectedRawBytes,
    });
  }
  let raw;
  try {
    raw = inflateSync(idatBuf, { maxOutputLength: MAX_INF });
  } catch {
    return bad('inflate', wh);
  }
  if (il !== 0) return checkEntropy(idatBuf, w, h, 0.01, Infinity, raw, { bitDepth: bd, interlace: il });
  if (raw.length < expectedRawBytes) return bad('trunc', wh);

  const bpp = Math.max(1, Math.ceil(bpx / 8));
  const mx = (w * 0.02) | 0;
  const my = (h * 0.02) | 0;
  const cols = [];
  const rows = new Map();
  let maxY = 0;
  for (let g = 0; g < 32; g++) {
    cols.push(Math.min(w - 1, mx + Math.floor(((g + 0.5) * Math.max(1, w - mx * 2)) / 32)));
    const sy = Math.min(h - 1, my + Math.floor(((g + 0.5) * Math.max(1, h - my * 2)) / 32));
    rows.set(sy, (rows.get(sy) || 0) + 1);
    if (sy > maxY) maxY = sy;
  }

  let prev = new Uint8Array(stride);
  let cur = new Uint8Array(stride);
  const buckets = new Set();
  let sCnt = 0;
  let tCnt = 0;
  let bCnt = 0;
  let wCnt = 0;
  let sumL = 0;
  let sumL2 = 0;

  for (let y = 0; y <= maxY; y++) {
    const base = y * rowLen;
    if (!unfilterRow(raw[base], raw, base + 1, stride, bpp, cur, prev)) return bad('filter', wh);
    for (let rep = rows.get(y) || 0; rep > 0; rep--) {
      for (const sx of cols) {
        const [r, g, b, a] = samplePngPx(cur, sx, ct, bd, plte, trns);
        sCnt++;
        if (a < 16) tCnt++;
        else if (r <= 12 && g <= 12 && b <= 12) bCnt++;
        else if (r >= 243 && g >= 243 && b >= 243) wCnt++;
        buckets.add(((r >> 4) << 8) | ((g >> 4) << 4) | (b >> 4));
        const l = 0.299 * r + 0.587 * g + 0.114 * b;
        sumL += l;
        sumL2 += l * l;
      }
    }
    [prev, cur] = [cur, prev];
  }

  const [tr, br, wr, mean] = [tCnt, bCnt, wCnt, sumL].map((n) => (sCnt ? n / sCnt : 0));
  const blr = Math.max(tr, br, wr);
  const std = sCnt ? Math.sqrt(Math.max(0, sumL2 / sCnt - mean * mean)) : 0;
  const pixelStats = {
    sampleCount: sCnt,
    uniqueColorBuckets: buckets.size,
    meanLuma: rnd(mean, 2),
    lumaStdDev: rnd(std, 2),
    transparentRatio: rnd(tr, 4),
    blackRatio: rnd(br, 4),
    whiteRatio: rnd(wr, 4),
    blankRatio: rnd(blr, 4),
    bitDepth: bd,
  };
  if (tr >= 0.98) return { ok: false, code: 'DEGENERATE_FULLY_TRANSPARENT', ...wh, pixelStats, reason: 'transparent' };
  if ((buckets.size <= 2 && std < 2) || (blr >= 0.995 && std < 3)) {
    return { ok: false, code: 'DEGENERATE_SOLID_OR_BLANK_IMAGE', ...wh, pixelStats, reason: 'blank' };
  }
  return { ok: true, code: 'OK', ...wh, pixelStats };
}

function parseJpeg(buf) {
  let eoi = false;
  for (let i = buf.length - 2; i >= Math.max(0, buf.length - 64); i--)
    if (buf[i] === 0xff && buf[i + 1] === 0xd9) {
      eoi = true;
      break;
    }
  if (!eoi) return bad('JPEG');
  let off = 2;
  while (off + 4 <= buf.length) {
    if (buf[off] !== 0xff) {
      off++;
      continue;
    }
    while (off < buf.length && buf[off] === 0xff) off++;
    const mk = buf[off++];
    if (off > buf.length || mk === 0xd9 || mk === 0xda) break;
    if (mk === 0x01 || (mk >= 0xd0 && mk <= 0xd7)) continue;
    if (off + 2 > buf.length) break;
    const len = buf.readUInt16BE(off);
    if (len < 2 || off + len > buf.length) return bad('JPEG');
    if (mk >= 0xc0 && mk <= 0xcf && mk !== 0xc4 && mk !== 0xc8 && mk !== 0xcc) {
      return len < 7 ? bad('JPEG') : { ok: true, height: buf.readUInt16BE(off + 3), width: buf.readUInt16BE(off + 5) };
    }
    off += len;
  }
  return bad('JPEG');
}

function parseWebp(buf) {
  if (buf.length < 30 || buf.readUInt32LE(4) < 22 || buf.readUInt32LE(4) + 8 > buf.length) return bad('WebP');
  const ck = buf.toString('ascii', 12, 16);
  if (ck === 'VP8X')
    return {
      ok: true,
      width: 1 + (buf[24] | (buf[25] << 8) | (buf[26] << 16)),
      height: 1 + (buf[27] | (buf[28] << 8) | (buf[29] << 16)),
    };
  if (ck === 'VP8L') {
    if (buf[20] !== 0x2f) return bad('VP8L');
    const b = buf.readUInt32LE(21);
    return { ok: true, width: (b & 0x3fff) + 1, height: ((b >> 14) & 0x3fff) + 1 };
  }
  if (ck === 'VP8 ' && buf[23] === 0x9d && buf[24] === 0x01 && buf[25] === 0x2a) {
    return { ok: true, width: buf.readUInt16LE(26) & 0x3fff, height: buf.readUInt16LE(28) & 0x3fff };
  }
  return bad('WebP');
}

export function inspectImageFileSync(
  filePath,
  {
    baseDir = '',
    projectDir = '',
    allowedRoots = [],
    minBytes = 1024,
    maxBytes = 25 * 1024 * 1024,
    minWidth = 200,
    minHeight = 200,
  } = {},
) {
  const ctx = { absPath: '', relPath: '', sha256: null, format: null, width: 0, height: 0, bytes: 0 };
  const mk = (partial) => {
    const ok = Boolean(partial.ok);
    const code = partial.code || (ok ? 'OK' : 'FILE_MISSING');
    const reason = partial.reason || '';
    const s = partial.pixelStats || null;
    return {
      ok,
      code,
      ...ctx,
      distinctColors: s?.uniqueColorBuckets ?? null,
      lumaStdDev: s?.lumaStdDev ?? null,
      blankRatio: s?.blankRatio ?? null,
      blackRatio: s?.blackRatio ?? null,
      whiteRatio: s?.whiteRatio ?? null,
      pixelStats: s,
      reason,
      ...partial,
      failureCode: ok ? null : code,
      failureReason: ok ? '' : reason,
    };
  };

  const trimmed = typeof filePath === 'string' ? filePath.trim() : '';
  if (!trimmed) return mk({ code: 'FILE_MISSING', reason: 'empty' });
  const base = baseDir || projectDir ? resolve(baseDir || projectDir) : '';
  ctx.absPath = isAbsolute(trimmed) ? resolve(trimmed) : base ? resolve(base, trimmed) : resolve(trimmed);
  ctx.relPath = (base ? relative(base, ctx.absPath) : trimmed).replace(/\\/g, '/');
  const tryStat = (fn) => {
    try {
      return existsSync(ctx.absPath) ? fn(ctx.absPath) : null;
    } catch {
      return null;
    }
  };
  const lst = tryStat(lstatSync);
  if (!lst) return mk({ code: 'FILE_MISSING', reason: trimmed });

  const roots = (Array.isArray(allowedRoots) ? allowedRoots : [])
    .filter((r) => typeof r === 'string' && r.trim())
    .map((r) => resolve(r));
  const bounds = roots.length ? roots : base ? [base] : [];
  if (bounds.length) {
    const real = realpathSafe(ctx.absPath);
    if (
      !bounds.some((r) => {
        const rel = relative(realpathSafe(r), real);
        return rel === '' || (rel !== '..' && !/^\.\.[\\/]/.test(rel) && !isAbsolute(rel));
      })
    ) {
      return mk({ code: 'SYMLINK_ESCAPE_FORBIDDEN', reason: trimmed });
    }
  } else if (lst.isSymbolicLink()) return mk({ code: 'SYMLINK_ESCAPE_FORBIDDEN', reason: trimmed });

  const st = tryStat(statSync);
  if (!st) return mk({ code: 'FILE_MISSING', reason: trimmed });
  if (!st.isFile()) return mk({ code: 'NOT_A_REGULAR_FILE', reason: trimmed });
  ctx.bytes = st.size;
  const ext = extname(ctx.absPath).toLowerCase();
  if (!IMG_EXT_RE.test(ext)) return mk({ code: 'UNSUPPORTED_IMAGE_FORMAT', reason: ext });
  if (ctx.bytes > maxBytes) return mk({ code: 'FILE_TOO_LARGE', reason: `${ctx.bytes}>${maxBytes}` });
  if (ctx.bytes < 24) return mk({ code: 'FILE_TOO_SMALL', reason: `${ctx.bytes}<${minBytes}` });

  const buf = readFileSync(ctx.absPath);
  ctx.bytes = buf.length;
  ctx.sha256 = sha256Buf(buf);

  if (ctx.bytes >= 24 && buf.subarray(0, 8).equals(PNG_MAGIC)) {
    ctx.format = 'png';
    const p = parsePng(buf, minWidth, minHeight);
    return !p.ok
      ? mk(p)
      : ctx.bytes < minBytes
        ? mk({ ...p, ok: false, code: 'FILE_TOO_SMALL', reason: `${ctx.bytes}<${minBytes}` })
        : mk(p);
  }
  if (ctx.bytes < minBytes) return mk({ code: 'FILE_TOO_SMALL', reason: `${ctx.bytes}<${minBytes}` });

  const isJpeg = ctx.bytes >= 16 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  const isWebp = ctx.bytes >= 30 && buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP';
  if (!isJpeg && !isWebp) return mk({ code: 'INVALID_IMAGE_HEADER', reason: 'magic' });

  ctx.format = isJpeg ? 'jpeg' : 'webp';
  const p = isJpeg ? parseJpeg(buf) : parseWebp(buf);
  if (!p.ok) return mk(p);
  return p.width < minWidth || p.height < minHeight
    ? mk(smallRes(p.width, p.height, minWidth, minHeight))
    : mk(checkEntropy(buf, p.width, p.height, 0.005, 2048));
}
