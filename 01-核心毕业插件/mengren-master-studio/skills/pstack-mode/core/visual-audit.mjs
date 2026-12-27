import { existsSync, lstatSync, readFileSync, statSync } from 'node:fs';
import { extname, isAbsolute, relative, resolve } from 'node:path';
import { inflateSync } from 'node:zlib';
import { realpathSafe, sha256Buf } from './fs-safety.mjs';

const IMAGE_EXT_RE = /\.(?:png|jpe?g|webp)$/i;
const VALID_PNG_BIT_DEPTHS = {
  0: new Set([1, 2, 4, 8, 16]),
  2: new Set([8, 16]),
  3: new Set([1, 2, 4, 8]),
  4: new Set([8, 16]),
  6: new Set([8, 16]),
};

export function isImageFilePath(filePath) {
  return typeof filePath === 'string' && IMAGE_EXT_RE.test(filePath.trim());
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

function samplePngPixel(currRow, sx, colorType, bitDepth, plte, trns) {
  let r = 0;
  let g = 0;
  let b = 0;
  let a = 255;

  if (bitDepth === 8) {
    const bpp = colorType === 0 ? 1 : colorType === 2 ? 3 : colorType === 3 ? 1 : colorType === 4 ? 2 : 4;
    const px = sx * bpp;
    if (colorType === 0) {
      r = g = b = currRow[px];
    } else if (colorType === 2) {
      r = currRow[px];
      g = currRow[px + 1];
      b = currRow[px + 2];
    } else if (colorType === 3) {
      const idx = currRow[px];
      if (plte && idx * 3 + 2 < plte.length) {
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
    return { r, g, b, a };
  }

  if (bitDepth === 16) {
    const channels = colorType === 0 ? 1 : colorType === 2 ? 3 : colorType === 4 ? 2 : 4;
    const px = sx * channels * 2;
    if (colorType === 0) {
      r = g = b = currRow[px];
    } else if (colorType === 2) {
      r = currRow[px];
      g = currRow[px + 2];
      b = currRow[px + 4];
    } else if (colorType === 4) {
      r = g = b = currRow[px];
      a = currRow[px + 2];
    } else {
      r = currRow[px];
      g = currRow[px + 2];
      b = currRow[px + 4];
      a = currRow[px + 6];
    }
    return { r, g, b, a };
  }

  const bitOffset = sx * bitDepth;
  const byteIdx = bitOffset >> 3;
  const shift = 8 - bitDepth - (bitOffset & 7);
  const mask = (1 << bitDepth) - 1;
  const val = (currRow[byteIdx] >> shift) & mask;
  if (colorType === 3) {
    if (plte && val * 3 + 2 < plte.length) {
      r = plte[val * 3];
      g = plte[val * 3 + 1];
      b = plte[val * 3 + 2];
    }
    if (trns && val < trns.length) a = trns[val];
  } else {
    const scaled = Math.round((val * 255) / mask);
    r = g = b = scaled;
  }
  return { r, g, b, a };
}

function reconstructPngScanline(filterType, raw, srcOff, stride, bpp, currRow, prevRow) {
  if (filterType === 0) {
    currRow.set(raw.subarray(srcOff, srcOff + stride));
    return true;
  }
  if (filterType === 1) {
    for (let x = 0; x < stride; x++) {
      currRow[x] = (raw[srcOff + x] + (x >= bpp ? currRow[x - bpp] : 0)) & 0xff;
    }
    return true;
  }
  if (filterType === 2) {
    for (let x = 0; x < stride; x++) {
      currRow[x] = (raw[srcOff + x] + prevRow[x]) & 0xff;
    }
    return true;
  }
  if (filterType === 3) {
    for (let x = 0; x < stride; x++) {
      const a = x >= bpp ? currRow[x - bpp] : 0;
      const b = prevRow[x];
      currRow[x] = (raw[srcOff + x] + ((a + b) >>> 1)) & 0xff;
    }
    return true;
  }
  if (filterType === 4) {
    for (let x = 0; x < stride; x++) {
      const a = x >= bpp ? currRow[x - bpp] : 0;
      const b = prevRow[x];
      const c = x >= bpp ? prevRow[x - bpp] : 0;
      currRow[x] = (raw[srcOff + x] + paethPredictor(a, b, c)) & 0xff;
    }
    return true;
  }
  return false;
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
  if (
    !VALID_PNG_BIT_DEPTHS[colorType] ||
    !VALID_PNG_BIT_DEPTHS[colorType].has(bitDepth) ||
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
  const channelsEst = colorType === 0 ? 1 : colorType === 2 ? 3 : colorType === 3 ? 1 : colorType === 4 ? 2 : 4;
  const strideEst = Math.ceil((width * channelsEst * bitDepth) / 8);
  const expectedRawBytes = height * (1 + strideEst);
  const MAX_INFLATE_BYTES = 64 * 1024 * 1024;
  if (expectedRawBytes > MAX_INFLATE_BYTES) {
    const pixels = width * height;
    const bytesPerPixel = pixels > 0 ? idatBuf.length / pixels : 0;
    const idatEntropy = computeByteShannonEntropy(idatBuf);
    const pixelStats = {
      bytesPerPixel: Number(bytesPerPixel.toFixed(5)),
      byteEntropy: Number(idatEntropy.toFixed(2)),
      bitDepth,
      oversizedPngFallback: true,
      expectedRawBytes,
    };
    if (idatEntropy < 3.5 || (pixels >= 40000 && bytesPerPixel < 0.005)) {
      return {
        ok: false,
        code: 'DEGENERATE_SOLID_OR_BLANK_IMAGE',
        width,
        height,
        pixelStats,
        reason: `超大 PNG 截图(${width}x${height})疑似纯色或空白退化图 (bytesPerPixel=${pixelStats.bytesPerPixel}, byteEntropy=${pixelStats.byteEntropy})`,
      };
    }
    return { ok: true, code: 'OK', width, height, pixelStats };
  }
  let raw;
  try {
    raw = inflateSync(idatBuf, { maxOutputLength: MAX_INFLATE_BYTES });
  } catch (err) {
    return {
      ok: false,
      code: 'TRUNCATED_OR_CORRUPT_IMAGE',
      width,
      height,
      reason: `PNG IDAT 解压失败: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (interlace !== 0) {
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

  const channels = colorType === 0 ? 1 : colorType === 2 ? 3 : colorType === 3 ? 1 : colorType === 4 ? 2 : 4;
  const bitsPerPixel = channels * bitDepth;
  const bpp = Math.max(1, Math.ceil(bitsPerPixel / 8));
  const stride = Math.ceil((width * bitsPerPixel) / 8);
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
  let blackCount = 0;
  let whiteCount = 0;
  let sumLuma = 0;
  let sumLumaSq = 0;

  for (let y = 0; y <= maxSampleRow; y++) {
    const base = y * rowLen;
    const filterType = raw[base];
    if (!reconstructPngScanline(filterType, raw, base + 1, stride, bpp, currRow, prevRow)) {
      return { ok: false, code: 'TRUNCATED_OR_CORRUPT_IMAGE', width, height, reason: `非法 PNG 滤镜类型: ${filterType}` };
    }

    const rowWeight = sampleRowMap.get(y);
    if (rowWeight) {
      for (let w = 0; w < rowWeight; w++) {
        for (const sx of sampleCols) {
          const { r, g, b, a } = samplePngPixel(currRow, sx, colorType, bitDepth, plte, trns);
          sampleCount++;
          if (a < 16) {
            transparentCount++;
          } else {
            if (r <= 12 && g <= 12 && b <= 12) blackCount++;
            else if (r >= 243 && g >= 243 && b >= 243) whiteCount++;
          }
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
  const blackRatio = sampleCount > 0 ? blackCount / sampleCount : 0;
  const whiteRatio = sampleCount > 0 ? whiteCount / sampleCount : 0;
  const blankRatio = Math.max(transparentRatio, blackRatio, whiteRatio);
  const meanLuma = sampleCount > 0 ? sumLuma / sampleCount : 0;
  const lumaStdDev = sampleCount > 0 ? Math.sqrt(Math.max(0, sumLumaSq / sampleCount - meanLuma * meanLuma)) : 0;
  const pixelStats = {
    sampleCount,
    uniqueColorBuckets: buckets.size,
    meanLuma: Number(meanLuma.toFixed(2)),
    lumaStdDev: Number(lumaStdDev.toFixed(2)),
    transparentRatio: Number(transparentRatio.toFixed(4)),
    blackRatio: Number(blackRatio.toFixed(4)),
    whiteRatio: Number(whiteRatio.toFixed(4)),
    blankRatio: Number(blankRatio.toFixed(4)),
    bitDepth,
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
  if ((blankRatio >= 0.995 || whiteRatio >= 0.995) && lumaStdDev < 3.0) {
    return {
      ok: false,
      code: 'DEGENERATE_SOLID_OR_BLANK_IMAGE',
      width,
      height,
      pixelStats,
      reason: `PNG 截图几乎全黑或全白 (blankRatio=${pixelStats.blankRatio}, whiteRatio=${pixelStats.whiteRatio}, lumaStdDev=${pixelStats.lumaStdDev})`,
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
  const mkRes = (partial) => {
    const ok = Boolean(partial.ok);
    const code = partial.code || (ok ? 'OK' : 'FILE_MISSING');
    const reason = partial.reason || '';
    const stats = partial.pixelStats || null;
    return {
      ok,
      code,
      failureCode: ok ? null : code,
      absPath: '',
      relPath: '',
      sha256: null,
      format: null,
      width: 0,
      height: 0,
      bytes: 0,
      distinctColors: stats?.uniqueColorBuckets ?? null,
      lumaStdDev: stats?.lumaStdDev ?? null,
      blankRatio: stats?.blankRatio ?? null,
      blackRatio: stats?.blackRatio ?? null,
      whiteRatio: stats?.whiteRatio ?? null,
      pixelStats: stats,
      reason,
      failureReason: ok ? '' : reason,
      ...partial,
      failureCode: ok ? null : code,
      failureReason: ok ? '' : reason,
    };
  };

  if (typeof filePath !== 'string' || !filePath.trim()) {
    return mkRes({ code: 'FILE_MISSING', reason: '截图路径为空' });
  }
  const trimmed = filePath.trim();
  const baseRaw = baseDir || projectDir || '';
  const resolvedBase = baseRaw ? resolve(baseRaw) : '';
  const absPath = isAbsolute(trimmed)
    ? resolve(trimmed)
    : resolvedBase
      ? resolve(resolvedBase, trimmed)
      : resolve(trimmed);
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
    return mkRes({
      code: 'UNSUPPORTED_IMAGE_FORMAT',
      absPath,
      relPath,
      bytes: st.size,
      reason: `不支持的截图扩展名: ${ext}`,
    });
  }
  if (st.size > maxBytes) {
    return mkRes({
      code: 'FILE_TOO_LARGE',
      absPath,
      relPath,
      bytes: st.size,
      reason: `截图体积过大 (${st.size}B > ${maxBytes}B)`,
    });
  }
  if (st.size < 24) {
    return mkRes({
      code: 'FILE_TOO_SMALL',
      absPath,
      relPath,
      bytes: st.size,
      reason: `截图体积过小 (${st.size}B < ${minBytes}B)`,
    });
  }

  const buf = readFileSync(absPath);
  const sha256 = sha256Buf(buf);

  const isPngMagic =
    buf.length >= 24 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a;
  const isJpegMagic = buf.length >= 16 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  const isWebpMagic =
    buf.length >= 30 && buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP';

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
    return mkRes({
      code: 'FILE_TOO_SMALL',
      absPath,
      relPath,
      sha256,
      bytes: buf.length,
      reason: `截图体积过小 (${buf.length}B < ${minBytes}B)`,
    });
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
