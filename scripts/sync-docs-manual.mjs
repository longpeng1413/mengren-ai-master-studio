import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isCliArgError, isMainEntry, parseCliArgs, sha256Buf } from './lib/kit-utils.mjs';

const THIS_FILE = fileURLToPath(import.meta.url);
const DEFAULT_KIT_ROOT = resolve(dirname(THIS_FILE), '..');

export const MANUAL_SOURCE_REL = '04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html';
export const DOCS_INDEX_REL = 'docs/index.html';
export const DOCS_NOJEKYLL_REL = 'docs/.nojekyll';

const SYNC_DOCS_CLI_SPEC = {
  allowedFlags: ['check', 'dry-run'],
  valueFlags: [],
};

export function checkDocsManualSync(kitRoot = DEFAULT_KIT_ROOT) {
  const root = resolve(kitRoot);
  const srcPath = join(root, MANUAL_SOURCE_REL);
  const dstPath = join(root, DOCS_INDEX_REL);
  const nojekyllPath = join(root, DOCS_NOJEKYLL_REL);
  const errors = [];

  let srcBuf = null;
  let dstBuf = null;
  let nojekyllBytes = null;

  if (!existsSync(srcPath)) {
    errors.push('SOURCE_NOT_FOUND');
  } else {
    srcBuf = readFileSync(srcPath);
    if (srcBuf.includes(13)) errors.push('SOURCE_CONTAINS_CRLF');
  }

  if (!existsSync(dstPath)) {
    errors.push('DOCS_INDEX_NOT_FOUND');
  } else {
    dstBuf = readFileSync(dstPath);
    if (dstBuf.includes(13)) errors.push('DOCS_INDEX_CONTAINS_CRLF');
  }

  if (srcBuf && dstBuf && !srcBuf.equals(dstBuf)) {
    errors.push('DOCS_INDEX_HASH_MISMATCH');
  }

  if (!existsSync(nojekyllPath)) {
    errors.push('DOCS_NOJEKYLL_NOT_FOUND');
  } else {
    nojekyllBytes = readFileSync(nojekyllPath).length;
    if (nojekyllBytes !== 0) errors.push('DOCS_NOJEKYLL_NOT_EMPTY');
  }

  return {
    ok: errors.length === 0,
    mode: 'check',
    sourceRel: MANUAL_SOURCE_REL,
    targetRel: DOCS_INDEX_REL,
    nojekyllRel: DOCS_NOJEKYLL_REL,
    sourceSha256: srcBuf ? sha256Buf(srcBuf) : null,
    targetSha256: dstBuf ? sha256Buf(dstBuf) : null,
    sourceBytes: srcBuf ? srcBuf.length : null,
    targetBytes: dstBuf ? dstBuf.length : null,
    nojekyllBytes,
    pureLf: Boolean(srcBuf && !srcBuf.includes(13) && dstBuf && !dstBuf.includes(13)),
    errors,
  };
}

export function syncDocsManual({ kitRoot = DEFAULT_KIT_ROOT, dryRun = false } = {}) {
  const root = resolve(kitRoot);
  const srcPath = join(root, MANUAL_SOURCE_REL);
  const dstPath = join(root, DOCS_INDEX_REL);
  const nojekyllPath = join(root, DOCS_NOJEKYLL_REL);
  const errors = [];

  if (!existsSync(srcPath)) {
    errors.push('SOURCE_NOT_FOUND');
  }
  const srcBuf = errors.length === 0 ? readFileSync(srcPath) : null;
  if (srcBuf && srcBuf.includes(13)) {
    errors.push('SOURCE_CONTAINS_CRLF');
  }

  if (errors.length > 0) {
    return {
      ok: false,
      mode: dryRun ? 'dry-run' : 'sync',
      dryRun: Boolean(dryRun),
      sourceRel: MANUAL_SOURCE_REL,
      targetRel: DOCS_INDEX_REL,
      nojekyllRel: DOCS_NOJEKYLL_REL,
      sourceSha256: srcBuf ? sha256Buf(srcBuf) : null,
      targetSha256: null,
      sourceBytes: srcBuf ? srcBuf.length : null,
      targetBytes: null,
      nojekyllBytes: null,
      pureLf: false,
      errors,
    };
  }

  const sourceSha256 = sha256Buf(srcBuf);
  if (!dryRun) {
    mkdirSync(dirname(dstPath), { recursive: true });
    writeFileSync(dstPath, srcBuf);
    writeFileSync(nojekyllPath, Buffer.alloc(0));
  }

  return {
    ok: true,
    mode: dryRun ? 'dry-run' : 'sync',
    dryRun: Boolean(dryRun),
    sourceRel: MANUAL_SOURCE_REL,
    targetRel: DOCS_INDEX_REL,
    nojekyllRel: DOCS_NOJEKYLL_REL,
    sourceSha256,
    targetSha256: sourceSha256,
    sourceBytes: srcBuf.length,
    targetBytes: srcBuf.length,
    nojekyllBytes: 0,
    pureLf: true,
    errors: [],
  };
}

if (isMainEntry(import.meta.url)) {
  try {
    const { flags } = parseCliArgs(process.argv.slice(2), SYNC_DOCS_CLI_SPEC);
    const res = flags.check
      ? checkDocsManualSync(DEFAULT_KIT_ROOT)
      : syncDocsManual({ kitRoot: DEFAULT_KIT_ROOT, dryRun: Boolean(flags['dry-run']) });
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exit(1);
  } catch (err) {
    const code = isCliArgError(err) ? err.code : undefined;
    console.error(
      JSON.stringify(
        { ok: false, ...(code ? { code } : {}), error: err instanceof Error ? err.message : String(err) },
        null,
        2,
      ),
    );
    process.exit(isCliArgError(err) ? 2 : 1);
  }
}
