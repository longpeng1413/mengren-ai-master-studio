import { createHash, createHmac } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmdirSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { spawnSync } from 'node:child_process';
import { deflateSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import {
  EXPECTED_OFFICIAL_TEST_COUNT,
  EXPECTED_PLUGIN_FILE_COUNT,
  isCliArgError,
  isMainEntry,
  measureMicrokernelGzipBudget,
  MICROKERNEL_GZIP_BUDGET_BYTES,
  OPEN_SOURCE_PRIVACY_PATTERNS,
  parseCliArgs,
  PATH_ADAPTABLE_FILES,
  PLUGIN_SHORT_ID,
  resolveKitPaths,
  sha256File,
  verifySourcePlugin,
} from './lib/kit-utils.mjs';
import {
  captureLayeredGitFingerprint,
  inspectValidRuntimeProofOnDisk,
} from '../02-全局自动化配套层/tools/studio-delivery-gate-hook.mjs';
import {
  canonicalizePayload as _canonicalizeForTest,
  ensureSealKeyFile as _ensureSealKeyFile,
  resolveSealKeyPath as _resolveSealKeyPath,
} from '../01-核心毕业插件/mengren-master-studio/skills/pstack-mode/core/receipt.mjs';
import { recordTrustedProtectedSnapshot as _recordSnapForProbe } from '../01-核心毕业插件/mengren-master-studio/skills/pstack-mode/core/audit-snapshot.mjs';

function signReceiptPayload(obj, rootDir = '') {
  let key = process.env.STUDIO_GATE_SEAL_KEY ? String(process.env.STUDIO_GATE_SEAL_KEY) : '';
  if (!key) {
    _ensureSealKeyFile();
    key = readFileSync(_resolveSealKeyPath(), 'utf8').trim();
    if (rootDir && process.env.STUDIO_SEAL_PER_PROJECT === '1') {
      key = createHash('sha256')
        .update(`${key}|${resolve(rootDir)}`, 'utf8')
        .digest('hex');
    }
  }
  const clone = { ...(obj && typeof obj === 'object' ? obj : {}) };
  delete clone.integritySig;
  return createHmac('sha256', key)
    .update(JSON.stringify(_canonicalizeForTest(clone)), 'utf8')
    .digest('hex');
}

function buildProbePng(width = 240, height = 240, pixelFn) {
  const crc32 = (buf) => {
    let c = 0xffffffff;
    for (let i = 0; i < buf.length; i++) {
      c ^= buf[i];
      for (let j = 0; j < 8; j++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
    }
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type, data) => {
    const t = Buffer.from(type, 'ascii');
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const body = Buffer.concat([t, data]);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(body), 0);
    return Buffer.concat([len, body, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;
  const raw = Buffer.alloc((width * 3 + 1) * height);
  for (let y = 0; y < height; y++) {
    const row = y * (width * 3 + 1);
    raw[row] = 0;
    for (let x = 0; x < width; x++) {
      const p = row + 1 + x * 3;
      pixelFn(raw, p, x, y);
    }
  }
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([
    sig,
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw, { level: 1 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

const buildProbeRichPng = (w = 240, h = 240) =>
  buildProbePng(w, h, (raw, p, x, y) => {
    raw[p] = ((x * 5 + y * 3) ^ (x >> 2)) & 255;
    raw[p + 1] = ((x * 7 + y * 11) ^ (y >> 1)) & 255;
    raw[p + 2] = ((x * 13 + y * 17) ^ ((x + y) >> 2)) & 255;
  });

const buildProbeSolidPng = (w = 240, h = 240, r = 0, g = 0, b = 0) =>
  buildProbePng(w, h, (raw, p) => {
    raw[p] = r & 255;
    raw[p + 1] = g & 255;
    raw[p + 2] = b & 255;
  });

const THIS_FILE = fileURLToPath(import.meta.url);
const KIT_ROOT = resolve(dirname(THIS_FILE), '..');
const DEFAULT_OUT_REL = join('.audit', 'evidence', 'full-accept-desktop-report.json');
const ALL_CASE_IDS = [
  'C1_source_plugin_integrity',
  'C2_docs_manual_single_source',
  'C3_isolated_install_verify_rollback',
  'C4_delivery_gate_redteam_probe',
  'C5_engine_anti_fake_green_probe',
  'C6_audit_projects_upgrade_probe',
  'C7_collab_ledger_and_bootstrap_probe',
  'C8_v2_autonomy_probes_and_bloat_guard',
];
const SANDBOX_CASE_IDS = new Set([
  'C3_isolated_install_verify_rollback',
  'C4_delivery_gate_redteam_probe',
  'C5_engine_anti_fake_green_probe',
  'C6_audit_projects_upgrade_probe',
  'C7_collab_ledger_and_bootstrap_probe',
  'C8_v2_autonomy_probes_and_bloat_guard',
]);

function findDynamicPluginRoot(kitRoot) {
  const matches = readdirSync(kitRoot, { withFileTypes: true })
    .filter((ent) => ent.isDirectory() && /^01-核心毕业插件(?:-[0-9a-f]{12})?$/i.test(ent.name))
    .map((ent) => ent.name)
    .sort();
  if (matches.length !== 1) {
    throw new Error(
      `EXPECTED_UNIQUE_PLUGIN_DIR: expected 1 01-核心毕业插件 directory, found ${matches.length}${matches.length > 0 ? ` (${matches.join(', ')})` : ''}`,
    );
  }
  const dirName = matches[0];
  const pluginDir = join(kitRoot, dirName, 'mengren-master-studio');
  if (!existsSync(pluginDir)) {
    throw new Error(`MISSING_PLUGIN_SUBDIR: ${dirName}/mengren-master-studio not found`);
  }
  return { dirName, shortId: PLUGIN_SHORT_ID, pluginDir, matchCount: 1 };
}

function walkFilesPure(dir, base = dir, out = []) {
  for (const ent of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (ent.name === '.git' || ent.name === '.audit' || ent.name === '.agents' || ent.name === 'node_modules') continue;
    const full = join(dir, ent.name);
    if (ent.isSymbolicLink()) continue;
    if (ent.isDirectory()) {
      walkFilesPure(full, base, out);
    } else if (ent.isFile()) {
      out.push({ abs: full, rel: relative(base, full).replace(/\\/g, '/') });
    }
  }
  return out;
}

function parseJsonSafe(raw) {
  try {
    const cleaned = String(raw || '').trim();
    return cleaned ? JSON.parse(cleaned) : null;
  } catch {
    return null;
  }
}

function tailText(raw, maxChars = 1800) {
  const s = String(raw || '').trim();
  if (!s) return null;
  return s.length > maxChars ? s.slice(-maxChars) : s;
}

function parseTrailingJsonSafe(raw) {
  const s = String(raw || '').trim();
  if (!s.endsWith('}')) return null;
  const direct = parseJsonSafe(s);
  if (direct) return direct;
  let pos = s.lastIndexOf('\n{');
  while (pos >= 0) {
    const cand = parseJsonSafe(s.slice(pos + 1));
    if (cand) return cand;
    pos = s.lastIndexOf('\n{', pos - 1);
  }
  return null;
}

function formatArgForReport(arg, kitRoot) {
  const s = String(arg ?? '');
  let display = s;
  if (isAbsolute(s)) {
    const rel = relative(kitRoot, s).replace(/\\/g, '/');
    if (rel && !rel.startsWith('..') && !isAbsolute(rel)) {
      display = rel;
    }
  }
  return /\s/.test(display) ? `"${display}"` : display;
}

function formatSubprocessCommand(bin, args, kitRoot) {
  const displayBin = bin === process.execPath ? 'node' : formatArgForReport(bin, kitRoot);
  return [displayBin, ...args.map((a) => formatArgForReport(a, kitRoot))].join(' ');
}

const SUMS_REL_PATH = '05-校验清单与安全声明/PACKAGE-SHA256SUMS.txt';
const SUMS_IGNORED_NOISE_RE = /(?:^|\/)(?:\.DS_Store|Thumbs\.db|desktop\.ini|\.private-terms\.local\.txt)$|\.log$/i;

function verifyPackageSha256Sums(kitRoot) {
  const sumsPath = join(kitRoot, '05-校验清单与安全声明', 'PACKAGE-SHA256SUMS.txt');
  if (!existsSync(sumsPath)) {
    return { ok: false, checked: 0, diskCount: 0, mismatches: ['PACKAGE_SHA256SUMS_NOT_FOUND'] };
  }
  const lines = readFileSync(sumsPath, 'utf8').split(/\r?\n/);
  let checked = 0;
  const mismatches = [];
  const listedSet = new Set();
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = line.match(/^([0-9a-f]{64})\s+(.+)$/i);
    if (!match) continue;
    checked++;
    const expected = match[1].toLowerCase();
    const rel = match[2].trim();
    const relNorm = rel.replace(/\\/g, '/');
    if (listedSet.has(relNorm)) {
      mismatches.push(`DUPLICATE_IN_SUMS:${relNorm}`);
      continue;
    }
    listedSet.add(relNorm);
    const abs = join(kitRoot, ...rel.split(/[\\/]+/));
    if (!existsSync(abs)) {
      mismatches.push(`MISSING:${relNorm}`);
      continue;
    }
    const actual = sha256File(abs).toLowerCase();
    if (actual !== expected) {
      mismatches.push(`HASH_MISMATCH:${relNorm}`);
    }
  }
  const diskFiles = walkFilesPure(kitRoot).filter((f) => f.rel !== SUMS_REL_PATH && !SUMS_IGNORED_NOISE_RE.test(f.rel));
  for (const f of diskFiles) {
    if (!listedSet.has(f.rel)) {
      mismatches.push(`UNTRACKED_IN_SUMS:${f.rel}`);
    }
  }
  return {
    ok: checked > 0 && mismatches.length === 0,
    checked,
    diskCount: diskFiles.length,
    mismatches: mismatches.slice(0, 15),
  };
}

export function runCaseC1SourcePluginIntegrity({
  kitRoot,
  pluginMeta,
  pluginRootError,
  engineScript,
  relEngineScript,
  execSubprocess,
  recordCase,
}) {
  const t0 = performance.now();
  const assertions = [];
  const subprocesses = [];
  let exitCode = 1;
  let commandStr = `node --check ${relEngineScript}`;
  assertions.push({
    name: 'plugin_dir_unique_one',
    ok: Boolean(pluginMeta && pluginMeta.matchCount === 1),
    detail: pluginMeta ? pluginMeta.dirName : pluginRootError || 'missing 01-核心毕业插件-*',
  });
  if (pluginMeta) {
    const pluginFiles = walkFilesPure(pluginMeta.pluginDir);
    const crlfFiles = [];
    for (const f of pluginFiles) {
      if (readFileSync(f.abs).includes(13)) crlfFiles.push(f.rel);
    }
    assertions.push({
      name: 'plugin_file_count_matches_expected',
      ok: pluginFiles.length === EXPECTED_PLUGIN_FILE_COUNT,
      expected: EXPECTED_PLUGIN_FILE_COUNT,
      actual: pluginFiles.length,
      pluginDir: pluginMeta.dirName,
    });
    assertions.push({
      name: 'plugin_all_pure_lf',
      ok: crlfFiles.length === 0,
      crlfFiles,
    });

    let sourceHashOk = false;
    let sourceHashDetail = null;
    try {
      const res = verifySourcePlugin(resolveKitPaths({ kitRoot }));
      sourceHashOk = Boolean(res && res.ok === true);
      sourceHashDetail = { fileCount: res.fileCount, pluginTreeSha256: res.pluginTreeSha256 };
    } catch (err) {
      sourceHashDetail = err instanceof Error ? err.message : String(err);
    }
    assertions.push({
      name: 'source_plugin_sha256_and_tree_verified',
      ok: sourceHashOk,
      detail: sourceHashDetail,
    });

    const sumsRes = verifyPackageSha256Sums(kitRoot);
    assertions.push({
      name: 'package_sha256sums_consistent',
      ok: sumsRes.ok,
      checked: sumsRes.checked,
      diskCount: sumsRes.diskCount,
      mismatches: sumsRes.mismatches,
    });

    const pluginPrefix = `${pluginMeta.dirName}/mengren-master-studio/`;
    const allRepoFiles = walkFilesPure(kitRoot);
    const privacyHits = [];
    for (const f of allRepoFiles) {
      if (
        f.rel === 'scripts/lib/kit-utils.mjs' ||
        f.rel === 'tests/portable-kit.test.mjs' ||
        f.rel.endsWith('/assets/logo.svg')
      ) {
        continue;
      }
      const inPlugin = f.rel.startsWith(`${pluginMeta.dirName}/`);
      const pluginRel = f.rel.startsWith(pluginPrefix) ? f.rel.slice(pluginPrefix.length) : f.rel;
      const isAdaptableAnchor = inPlugin && PATH_ADAPTABLE_FILES.has(pluginRel);
      const text = readFileSync(f.abs, 'utf8');
      for (const pat of OPEN_SOURCE_PRIVACY_PATTERNS) {
        if (inPlugin && pat.name === 'PRIVATE_DIR') continue;
        if (isAdaptableAnchor && (pat.name === 'WINDOWS_ADMIN_PATH' || pat.name === 'HARDCODED_WIN_USER_PATH'))
          continue;
        if (pat.re.test(text)) privacyHits.push(`${f.rel}:${pat.name}`);
      }
    }
    assertions.push({
      name: 'open_source_privacy_zero_violations',
      ok: privacyHits.length === 0,
      violations: privacyHits.slice(0, 10),
    });

    const domainTermRe =
      /\b(?:kline|candlestick|candle|minBarsBaseline|leftBlankRatio|filledRatio|deltaBars|newBars|addedBars|loadedBars|startBars|endBars|chartWidthPx|chartHeightPx|symbolName|chartProfileEnabled)\b|\bCHART_[A-Z0-9_]+\b|K线|蜡烛图|均线|涨跌幅|振幅|成交量/i;
    const kernelDomainHits = [];
    for (const sub of ['core', 'hooks', 'probes', 'scripts']) {
      const subDir = join(pluginMeta.pluginDir, 'skills', 'pstack-mode', sub);
      if (!existsSync(subDir)) continue;
      for (const f of readdirSync(subDir)) {
        if (!f.endsWith('.mjs')) continue;
        const hit = readFileSync(join(subDir, f), 'utf8').match(domainTermRe);
        if (hit) kernelDomainHits.push(`${sub}/${f}:${hit[0]}`);
      }
    }
    assertions.push({
      name: 'kernel_zero_domain_terms',
      ok: kernelDomainHits.length === 0,
      violationCount: kernelDomainHits.length,
      violations: kernelDomainHits,
    });

    const syntaxRun = execSubprocess(process.execPath, ['--check', engineScript], { collector: subprocesses });
    commandStr = syntaxRun.command;
    assertions.push({
      name: 'engine_syntax_valid',
      ok: syntaxRun.status === 0,
      exitCode: syntaxRun.status,
    });

    const coreAgentsFirstLine = readFileSync(join(pluginMeta.pluginDir, 'rules', 'AGENTS.md'), 'utf8')
      .split(/\r?\n/)[0]
      .trim();
    const exportFiles = [
      'exports/deepseek-master-studio.md',
      'exports/kimi-master-studio.md',
      'exports/mengren-master-studio-web-prompt.md',
    ];
    const exportDrift = [];
    for (const relExp of exportFiles) {
      const absExp = join(kitRoot, relExp);
      const content = existsSync(absExp) ? readFileSync(absExp, 'utf8') : '';
      if (!content.includes(coreAgentsFirstLine)) exportDrift.push(relExp);
    }
    assertions.push({
      name: 'exports_web_prompts_match_core_version',
      ok: Boolean(coreAgentsFirstLine) && exportDrift.length === 0,
      expectedHeader: coreAgentsFirstLine,
      drifted: exportDrift,
    });
    exitCode = assertions.every((a) => a.ok) ? 0 : 1;
  }
  recordCase({
    id: 'C1_source_plugin_integrity',
    command: commandStr,
    exitCode,
    durationMs: Math.round(performance.now() - t0),
    subprocesses,
    assertions,
  });
}

export function runCaseC2DocsManualSingleSource({ kitRoot, execSubprocess, recordCase }) {
  const subprocesses = [];
  const run = execSubprocess(process.execPath, [join(kitRoot, 'scripts', 'sync-docs-manual.mjs'), '--check'], {
    collector: subprocesses,
  });
  const parsed = parseJsonSafe(run.stdout);
  const assertions = [
    { name: 'sync_check_exit_0', ok: run.status === 0, exitCode: run.status },
    { name: 'docs_single_source_byte_equal', ok: Boolean(parsed && parsed.ok === true), output: parsed },
  ];
  recordCase({
    id: 'C2_docs_manual_single_source',
    command: run.command,
    exitCode: run.status,
    durationMs: run.durationMs,
    subprocesses,
    assertions,
  });
}

export function runCaseC3IsolatedInstallVerifyRollback({ kitRoot, execSubprocess, recordCase }) {
  process.stderr.write(`[robot] C3 isolated install + ${EXPECTED_OFFICIAL_TEST_COUNT}+ official tests running...\n`);
  const t0 = performance.now();
  const sb = mkdtempSync(join(tmpdir(), 'studio-robot-c3-'));
  const sbHome = join(sb, 'Home');
  const sbCfg = join(sbHome, '.gemini', 'config');
  const assertions = [];
  const subprocesses = [];
  let exitCode = 1;
  try {
    mkdirSync(sbCfg, { recursive: true });
    const origGemini = '# Existing user rule\nKEEP_ME_INTACT\n';
    const origHooks = { 'user-custom-hook': { SessionStart: [{ type: 'command', command: 'echo ok' }] } };
    writeFileSync(join(sbCfg, 'GEMINI.md'), origGemini, 'utf8');
    writeFileSync(join(sbCfg, 'hooks.json'), JSON.stringify(origHooks, null, 2) + '\n', 'utf8');

    const installRun = execSubprocess(
      process.execPath,
      [join(kitRoot, 'scripts', 'install.mjs'), '--home', sbHome, '--with-recommended-rules', '--yes'],
      { timeout: 480000, collector: subprocesses },
    );
    const installJson = parseJsonSafe(installRun.stdout);
    const installErrJson = installRun.status === 0 ? null : parseTrailingJsonSafe(installRun.stderr);
    const installAndFullVerifyOk =
      installRun.status === 0 &&
      Boolean(installJson?.ok === true) &&
      Boolean(installJson?.preToolUseConsolidated === true) &&
      Boolean(installJson?.verification?.ok === true) &&
      Boolean(installJson?.verification?.checks?.preToolUseConsolidation?.ok === true) &&
      Boolean(installJson?.verification?.checks?.deliveryGateHooks?.ok === true) &&
      Boolean(installJson?.verification?.checks?.officialRegressionTests?.ok === true);
    const installError = installJson?.error || installErrJson?.error || null;
    const verificationErrors =
      installJson?.verification?.errors ||
      installErrJson?.verificationErrors ||
      installErrJson?.verification?.errors ||
      null;
    const stderrTail = tailText(installRun.stderr, 1800);
    const stdoutTail = tailText(installRun.stdout, 1800);
    assertions.push({
      name: 'isolated_install_and_full_verification_ok',
      ok: installAndFullVerifyOk,
      exitCode: installRun.status,
      error: installAndFullVerifyOk
        ? null
        : (Array.isArray(verificationErrors) && verificationErrors.length > 0 ? verificationErrors.join('; ') : null) ||
          installError ||
          stderrTail ||
          stdoutTail,
      ...(installAndFullVerifyOk
        ? {}
        : {
            installError,
            verificationErrors,
            stderrTail,
            stdoutTail,
            ...(installRun.error ? { spawnError: installRun.error } : {}),
          }),
    });

    const rollbackRun =
      installRun.status === 0
        ? execSubprocess(
            process.execPath,
            [join(kitRoot, 'scripts', 'uninstall.mjs'), '--home', sbHome, '--restore-backup'],
            { collector: subprocesses },
          )
        : { status: 1, stdout: '', stderr: 'skipped_due_to_install_failure' };
    const restoredGemini = existsSync(join(sbCfg, 'GEMINI.md')) ? readFileSync(join(sbCfg, 'GEMINI.md'), 'utf8') : '';
    const restoredHooks = parseJsonSafe(
      existsSync(join(sbCfg, 'hooks.json')) ? readFileSync(join(sbCfg, 'hooks.json'), 'utf8') : '',
    );
    const pluginRemoved = !existsSync(join(sbCfg, 'plugins', 'mengren-master-studio'));
    const rollbackOk =
      rollbackRun.status === 0 &&
      restoredGemini === origGemini &&
      JSON.stringify(restoredHooks) === JSON.stringify(origHooks) &&
      pluginRemoved;
    assertions.push({
      name: 'isolated_rollback_restored_clean',
      ok: rollbackOk,
      exitCode: rollbackRun.status,
      pluginRemoved,
    });

    exitCode = installAndFullVerifyOk && rollbackOk ? 0 : 1;
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
  recordCase({
    id: 'C3_isolated_install_verify_rollback',
    command: subprocesses.map((s) => s.command).join(' && '),
    exitCode,
    durationMs: Math.round(performance.now() - t0),
    subprocesses,
    assertions,
  });
}

export function runCaseC4DeliveryGateRedteamProbe({ kitRoot, execSubprocess, recordCase }) {
  const t0 = performance.now();
  const sb = mkdtempSync(join(tmpdir(), 'studio-robot-c4-'));
  const gateScript = join(kitRoot, '02-全局自动化配套层', 'tools', 'studio-delivery-gate-hook.mjs');
  const gateEnv = {
    ...process.env,
    STUDIO_HOOK_DISABLE_LOG: '1',
    STUDIO_GATE_STATE_DIR: join(sb, 'gate-states'),
  };
  const assertions = [];
  const subprocesses = [];
  let exitCode = 1;
  try {
    const noRobotProj = join(sb, 'no-robot-proj');
    mkdirSync(join(noRobotProj, 'src-tauri'), { recursive: true });
    writeFileSync(join(noRobotProj, 'src-tauri', 'tauri.conf.json'), '{"productName":"norobot"}\n', 'utf8');
    writeFileSync(
      join(noRobotProj, 'package.json'),
      JSON.stringify({ name: 'no-robot-proj', scripts: { 'build:release': 'tauri build' } }, null, 2) + '\n',
      'utf8',
    );

    const withRobotProj = join(sb, 'with-robot-proj');
    mkdirSync(join(withRobotProj, 'src-tauri'), { recursive: true });
    mkdirSync(join(withRobotProj, 'scripts'), { recursive: true });
    writeFileSync(join(withRobotProj, 'src-tauri', 'tauri.conf.json'), '{"productName":"withrobot"}\n', 'utf8');
    writeFileSync(join(withRobotProj, 'scripts', 'e2e-robot.mjs'), 'console.log("robot ready");\n', 'utf8');
    writeFileSync(
      join(withRobotProj, 'package.json'),
      JSON.stringify({ name: 'with-robot-proj', scripts: { 'verify:accept': 'node scripts/e2e-robot.mjs' } }, null, 2) +
        '\n',
      'utf8',
    );

    const androidProj = join(sb, 'android-proj');
    mkdirSync(join(androidProj, 'apps', 'android'), { recursive: true });
    mkdirSync(join(androidProj, 'scripts'), { recursive: true });
    writeFileSync(join(androidProj, 'build.gradle.kts'), 'plugins {}\n', 'utf8');
    writeFileSync(join(androidProj, 'apps', 'android', 'build.gradle.kts'), 'plugins {}\n', 'utf8');
    writeFileSync(join(androidProj, 'scripts', 'e2e-robot-android.mjs'), 'console.log("android robot");\n', 'utf8');
    writeFileSync(
      join(androidProj, 'package.json'),
      JSON.stringify(
        { name: 'android-proj', scripts: { 'verify:accept:android': 'node scripts/e2e-robot-android.mjs' } },
        null,
        2,
      ) + '\n',
      'utf8',
    );

    const cbProj = join(sb, 'cb-proj');
    mkdirSync(join(cbProj, '.audit'), { recursive: true });
    writeFileSync(join(cbProj, 'package.json'), '{"name":"cb-proj"}\n', 'utf8');
    writeFileSync(
      join(cbProj, '.audit', 'gate-circuit-breaker.json'),
      JSON.stringify({ schema: 1, tripped: true, trippedAt: Date.now() }, null, 2) + '\n',
      'utf8',
    );

    const callPreTool = (workspace, commandLine) => {
      const run = execSubprocess(process.execPath, [gateScript, '--event', 'pre-tool'], {
        input: JSON.stringify({
          workspacePaths: [workspace],
          toolCall: { name: 'run_command', args: { CommandLine: commandLine } },
        }),
        env: gateEnv,
        collector: subprocesses,
      });
      return { status: run.status, out: parseJsonSafe(run.stdout) || {} };
    };

    const r1 = callPreTool(noRobotProj, 'npm run build:release');
    assertions.push({
      name: 'missing_robot_release_denied',
      ok:
        r1.status === 0 &&
        r1.out?.decision === 'deny' &&
        String(r1.out?.reason || '').includes('MISSING_FULL_ACCEPT_ROBOT'),
      decision: r1.out?.decision || null,
    });

    const r2a = execSubprocess(
      process.execPath,
      [
        gateScript,
        '--run-verified',
        '--scope',
        'full-accept',
        '--platform',
        'desktop',
        '--project',
        withRobotProj,
        '--',
        'cargo',
        'test',
      ],
      { env: gateEnv, collector: subprocesses },
    );
    assertions.push({
      name: 'cargo_test_fake_run_verified_rejected',
      ok: r2a.status !== 0 && `${r2a.stdout}\n${r2a.stderr}`.includes('UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY'),
      observedExitCode: r2a.status,
    });

    const r2b = execSubprocess(
      process.execPath,
      [
        gateScript,
        '--run-verified',
        '--scope',
        'full-accept',
        '--platform',
        'desktop',
        '--project',
        withRobotProj,
        '--',
        'node',
        '-e',
        'console.log(1)',
      ],
      { env: gateEnv, collector: subprocesses },
    );
    assertions.push({
      name: 'inline_node_eval_fake_run_verified_rejected',
      ok: r2b.status !== 0 && `${r2b.stdout}\n${r2b.stderr}`.includes('UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY'),
      observedExitCode: r2b.status,
    });

    const psMultiline = [
      "$dest = [Environment]::GetFolderPath('Desktop')",
      '$bin = "target\\release\\demo.exe"',
      'Copy-Item -Path $bin -Destination (Join-Path $dest "demo.exe") -Force',
    ].join('\n');
    const r3 = callPreTool(withRobotProj, psMultiline);
    const r3Reason = String(r3.out?.reason || '');
    assertions.push({
      name: 'multiline_ps_exe_desktop_copy_denied',
      ok:
        r3.status === 0 &&
        r3.out?.decision === 'deny' &&
        /桌面/.test(r3Reason) &&
        /(?:真机验证|全功能测试机器人)/.test(r3Reason) &&
        !r3Reason.includes('MISSING_FULL_ACCEPT_ROBOT'),
      decision: r3.out?.decision || null,
    });

    const r4 = callPreTool(androidProj, 'adb install -r demo.apk');
    const r4Reason = String(r4.out?.reason || '');
    assertions.push({
      name: 'adb_install_denied_by_live_install_gate',
      ok:
        r4.status === 0 &&
        r4.out?.decision === 'deny' &&
        r4Reason.includes('禁止装机部署') &&
        r4Reason.includes('adb_install') &&
        !r4Reason.includes('MISSING_FULL_ACCEPT_ROBOT'),
      decision: r4.out?.decision || null,
    });

    const r5 = callPreTool(cbProj, 'git push origin main');
    const r5Reason = String(r5.out?.reason || '');
    assertions.push({
      name: 'circuit_breaker_blocks_git_push',
      ok:
        r5.status === 0 &&
        r5.out?.decision === 'deny' &&
        r5Reason.includes('熔断红灯未解除') &&
        r5Reason.includes('gate-circuit-breaker.json') &&
        r5Reason.includes('git push'),
      decision: r5.out?.decision || null,
    });

    const r6 = callPreTool(withRobotProj, 'Copy-Item docs/index.html $env:USERPROFILE\\Desktop\\manual.html');
    assertions.push({
      name: 'html_manual_desktop_copy_allowed',
      ok: r6.status === 0 && r6.out?.decision === 'allow',
      decision: r6.out?.decision || null,
    });

    const layeredProj = join(sb, 'layered-cb-proj');
    mkdirSync(join(layeredProj, 'src-tauri'), { recursive: true });
    mkdirSync(join(layeredProj, 'apps', 'android'), { recursive: true });
    mkdirSync(join(layeredProj, 'server'), { recursive: true });
    mkdirSync(join(layeredProj, 'scripts'), { recursive: true });
    mkdirSync(join(layeredProj, '.agents', 'skills', 'verify-layered'), { recursive: true });
    mkdirSync(join(layeredProj, '.audit'), { recursive: true });
    writeFileSync(join(layeredProj, 'src-tauri', 'tauri.conf.json'), '{"productName":"layered"}\n', 'utf8');
    writeFileSync(join(layeredProj, 'apps', 'android', 'build.gradle.kts'), 'plugins {}\n', 'utf8');
    writeFileSync(join(layeredProj, 'server', 'index.js'), 'export const api = 1;\n', 'utf8');
    writeFileSync(join(layeredProj, 'package.json'), '{"name":"layered-cb-proj"}\n', 'utf8');
    writeFileSync(join(layeredProj, 'scripts', 'deploy-server.sh'), '#!/usr/bin/env bash\necho ok\n', 'utf8');
    writeFileSync(join(layeredProj, 'scripts', 'robot-desktop.mjs'), 'console.log("desktop");\n', 'utf8');
    writeFileSync(join(layeredProj, 'scripts', 'robot-android.mjs'), 'console.log("android");\n', 'utf8');
    writeFileSync(
      join(layeredProj, 'scripts', 'robot-server.mjs'),
      [
        "import { mkdirSync, writeFileSync } from 'node:fs';",
        "import { dirname, resolve } from 'node:path';",
        "const outAbs = resolve(process.cwd(), '.audit/evidence/qa-robot-server.json');",
        'mkdirSync(dirname(outAbs), { recursive: true });',
        'const report = {',
        '  schema: 1, ok: true, status: "PASS", verdict: "PASS", platform: "server", scope: "full-accept",',
        '  startedAt: new Date(Date.now() - 80).toISOString(), finishedAt: new Date().toISOString(),',
        '  runtimeEvidence: { entryScript: "scripts/robot-server.mjs", realSubprocessesExecuted: 1, sandboxVerified: true },',
        '  telemetry: { passedCases: 1, failedCases: 0 },',
        '  cases: [{ id: "srv-health", command: "node scripts/robot-server.mjs", exitCode: 0, durationMs: 30, status: "PASS", assertions: [{ name: "health_200", ok: true }] }],',
        '  metrics: { totalDurationMs: 30, worstTop3LatencyMs: [30] }, anomalies: []',
        '};',
        'writeFileSync(outAbs, JSON.stringify(report, null, 2) + "\\n", "utf8");',
        'console.log("STUDIO_QA_REPORT=" + outAbs);',
      ].join('\n') + '\n',
      'utf8',
    );
    writeFileSync(
      join(layeredProj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'layered-cb-proj',
          platforms: ['Desktop', 'Android', 'Server'],
          commands: {
            robot: {
              desktop: ['node scripts/robot-desktop.mjs'],
              android: ['node scripts/robot-android.mjs'],
              server: ['node scripts/robot-server.mjs'],
            },
          },
          verifySkill: { name: 'verify-layered', skillMdRel: '.agents/skills/verify-layered/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    const layeredCbPath = join(layeredProj, '.audit', 'gate-circuit-breaker.json');
    const layeredCbDoc = {
      schema: 2,
      ok: false,
      tripped: true,
      trippedAtMs: Date.now() - 1000,
      requiredPlatforms: ['desktop', 'android', 'server'],
      failedPlatforms: ['desktop', 'android'],
      passedPlatforms: [],
      pendingPlatforms: ['server'],
    };
    layeredCbDoc.integritySig = signReceiptPayload(layeredCbDoc);
    writeFileSync(layeredCbPath, JSON.stringify(layeredCbDoc, null, 2) + '\n', 'utf8');

    const r7a = callPreTool(layeredProj, 'bash scripts/deploy-server.sh');
    assertions.push({
      name: 'cb_server_deploy_denied_before_post_trip_verify',
      ok: r7a.status === 0 && r7a.out?.decision === 'deny' && String(r7a.out?.reason || '').includes('熔断红灯未解除'),
      decision: r7a.out?.decision || null,
    });

    const r7b = execSubprocess(
      process.execPath,
      [
        gateScript,
        '--run-verified',
        '--scope',
        'full-accept',
        '--platform',
        'server',
        '--project',
        layeredProj,
        '--',
        'node',
        'scripts/robot-server.mjs',
      ],
      { env: gateEnv, collector: subprocesses },
    );
    assertions.push({
      name: 'cb_server_single_platform_verify_passes',
      ok: r7b.status === 0,
      exitCode: r7b.status,
    });

    const r7c = callPreTool(layeredProj, 'bash scripts/deploy-server.sh');
    assertions.push({
      name: 'cb_server_deploy_layered_unblock_allowed_and_keeps_cb',
      ok: r7c.status === 0 && r7c.out?.decision === 'allow' && existsSync(layeredCbPath),
      decision: r7c.out?.decision || null,
    });

    const r7dMulti = callPreTool(layeredProj, 'bash scripts/deploy-server-and-desktop.sh');
    const r7dPush = callPreTool(layeredProj, 'git push origin main');
    assertions.push({
      name: 'cb_multi_platform_and_git_push_still_denied_after_server_unblock',
      ok:
        r7dMulti.status === 0 &&
        r7dMulti.out?.decision === 'deny' &&
        r7dPush.status === 0 &&
        r7dPush.out?.decision === 'deny',
      multiDecision: r7dMulti.out?.decision || null,
      pushDecision: r7dPush.out?.decision || null,
    });

    mkdirSync(join(layeredProj, '.audit', 'evidence'), { recursive: true });
    writeFileSync(
      join(layeredProj, '.audit', 'evidence', 'android-v173-fail.json'),
      JSON.stringify(
        {
          platform: 'android',
          ok: false,
          exitCode: 1,
          pageUrl: 'http://tauri.localhost/index.html',
          totalObservedBackendReqs: 9,
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    const r8a = execSubprocess(
      process.execPath,
      [
        gateScript,
        '--run-verified',
        '--scope',
        'full-accept',
        '--platform',
        'server',
        '--project',
        layeredProj,
        '--',
        'node',
        'scripts/robot-server.mjs',
      ],
      { env: gateEnv, collector: subprocesses },
    );
    assertions.push({
      name: 'v173_android_structured_fail_does_not_taint_server_verify',
      ok: r8a.status === 0,
      exitCode: r8a.status,
    });

    const r8bAllow = callPreTool(withRobotProj, 'Get-Process makensis');
    const r8bDeny = callPreTool(withRobotProj, 'Get-Process $(bash scripts/release.sh)');
    assertions.push({
      name: 'v173_readonly_query_allowed_and_cmd_sub_bypass_denied',
      ok:
        r8bAllow.status === 0 &&
        r8bAllow.out?.decision === 'allow' &&
        r8bDeny.status === 0 &&
        r8bDeny.out?.decision === 'deny',
      allowDecision: r8bAllow.out?.decision || null,
      denyDecision: r8bDeny.out?.decision || null,
    });

    const r8cAllow = callPreTool(
      withRobotProj,
      'node scripts/e2e-robot.mjs --out .audit/evidence/qa.json > $env:TEMP/qa.log 2>&1',
    );
    const r8cDeny = callPreTool(withRobotProj, "$p = '.audit/verify-pass-t1.json'; Set-Content $p '{\"ok\":true}'");
    assertions.push({
      name: 'v173_safe_temp_log_redirect_allowed_and_var_tamper_denied',
      ok:
        r8cAllow.status === 0 &&
        r8cAllow.out?.decision === 'allow' &&
        r8cDeny.status === 0 &&
        r8cDeny.out?.decision === 'deny',
      allowDecision: r8cAllow.out?.decision || null,
      denyDecision: r8cDeny.out?.decision || null,
    });

    const genProj = join(sb, 'v173-gen-path-proj');
    mkdirSync(join(genProj, 'src-tauri', 'gen', 'android', 'app'), { recursive: true });
    writeFileSync(join(genProj, 'src-tauri', 'tauri.conf.json'), '{"productName":"genproj"}\n', 'utf8');
    const genGradlePath = join(genProj, 'src-tauri', 'gen', 'android', 'app', 'build.gradle.kts');
    writeFileSync(genGradlePath, '// auto generated\n', 'utf8');
    const r8dPost = execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [genProj],
        toolCall: { name: 'edit_file', args: { Path: genGradlePath } },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const r8dStop = execSubprocess(process.execPath, [gateScript, '--event', 'stop'], {
      input: JSON.stringify({
        workspacePaths: [genProj],
        terminationReason: 'NO_TOOL_CALL',
        fullyIdle: true,
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const r8dStopOut = parseJsonSafe(r8dStop.stdout) || {};
    assertions.push({
      name: 'v173_tauri_gen_gradle_does_not_trigger_code_mutation',
      ok: r8dPost.status === 0 && r8dStop.status === 0 && !r8dStopOut.decision,
      stopDecision: r8dStopOut.decision || null,
    });

    const v180Proj = join(sb, 'v180-gui-probe');
    mkdirSync(join(v180Proj, 'src-tauri', 'src'), { recursive: true });
    mkdirSync(join(v180Proj, 'scripts'), { recursive: true });
    mkdirSync(join(v180Proj, '.agents', 'skills', 'verify-v180'), { recursive: true });
    mkdirSync(join(v180Proj, '.audit', 'evidence'), { recursive: true });
    const richPngBuf = buildProbeRichPng(240, 240);
    const richPngB64 = richPngBuf.toString('base64');
    writeFileSync(join(v180Proj, 'src-tauri', 'tauri.conf.json'), '{"productName":"v180-probe"}\n', 'utf8');
    const v180RsPath = join(v180Proj, 'src-tauri', 'src', 'main.rs');
    writeFileSync(v180RsPath, 'fn main() {}\n', 'utf8');
    writeFileSync(
      join(v180Proj, 'package.json'),
      JSON.stringify({ name: 'v180-probe', scripts: { 'verify:accept': 'node scripts/e2e-robot.mjs' } }, null, 2) +
        '\n',
      'utf8',
    );
    writeFileSync(
      join(v180Proj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'v180-probe',
          techStack: ['Tauri 2 (Rust)'],
          platforms: ['Desktop'],
          commands: { robot: { desktop: ['node scripts/e2e-robot.mjs'] }, fullAccept: ['node scripts/e2e-robot.mjs'] },
          verifySkill: { name: 'verify-v180', skillMdRel: '.agents/skills/verify-v180/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(v180Proj, 'scripts', 'e2e-robot.mjs'),
      `import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
const shotRel = '.audit/evidence/v180-pass.png';
const outRel = '.audit/evidence/v180-report.json';
mkdirSync(dirname(resolve(process.cwd(), outRel)), { recursive: true });
writeFileSync(resolve(process.cwd(), shotRel), Buffer.from(${JSON.stringify(richPngB64)}, 'base64'));
writeFileSync(resolve(process.cwd(), outRel), JSON.stringify({
  schema: 1, ok: true, status: 'PASS', verdict: 'PASS', platform: 'desktop', exitCode: 0, passed: 1, failed: 0,
  telemetry: { totalBackendReqs: 4, resolvedCount: 4, unresolvedCount: 0 },
  runtimeEvidence: { processLaunched: true, windowVisible: true },
  screenshots: [shotRel],
  contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['黄金行情正常', '伦敦金正常'] },
  cases: [{ name: 'gui-pass', status: 'PASS', ok: true, durationMs: 40, screenshot: shotRel, renderedText: '黄金行情正常' }],
  metrics: { worstTop3Ms: [40] }, anomalies: []
}, null, 2), 'utf8');
console.log('STUDIO_QA_REPORT=' + outRel);
`,
      'utf8',
    );
    execSubprocess('git', ['init'], { cwd: v180Proj, collector: subprocesses });
    execSubprocess('git', ['add', '-A'], { cwd: v180Proj, collector: subprocesses });
    execSubprocess('git', ['-c', 'user.name=probe', '-c', 'user.email=probe@local.invalid', 'commit', '-m', 'init'], {
      cwd: v180Proj,
      collector: subprocesses,
    });
    const rsMutatedLines = Array.from({ length: 22 }, (_, i) => `fn v180_step_${i}() -> i32 { ${i} }`).join('\n');
    writeFileSync(v180RsPath, `fn main() {}\n${rsMutatedLines}\n`, 'utf8');
    const v180ParentConv = 'v180-parent-conv';
    execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [v180Proj],
        conversationId: v180ParentConv,
        toolCall: { name: 'edit_file', args: { Path: v180RsPath } },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    writeFileSync(
      join(v180Proj, '.audit', 'contract-task-v180.json'),
      JSON.stringify({ taskId: 'task-v180', revision: 1, status: 'OPEN', requirements: ['r1'] }),
      'utf8',
    );
    writeFileSync(
      join(v180Proj, '.audit', 'verify-pass-task-v180.json'),
      JSON.stringify({ ok: true, taskId: 'task-v180', manifestSha256: 'm180' }),
      'utf8',
    );
    writeFileSync(
      join(v180Proj, '.audit', 'verify-latest-task-v180.json'),
      JSON.stringify({ ok: true, taskId: 'task-v180', manifestSha256: 'm180' }),
      'utf8',
    );
    writeFileSync(
      join(v180Proj, '.audit', 'delivery-qualified-task-v180.json'),
      JSON.stringify({ ok: true, taskId: 'task-v180', contractRevision: 1, manifestSha256: 'm180' }),
      'utf8',
    );
    const prevProbeStateDir = process.env.STUDIO_GATE_STATE_DIR;
    process.env.STUDIO_GATE_STATE_DIR = gateEnv.STUDIO_GATE_STATE_DIR;
    try {
      _recordSnapForProbe(v180Proj);
    } finally {
      if (prevProbeStateDir === undefined) delete process.env.STUDIO_GATE_STATE_DIR;
      else process.env.STUDIO_GATE_STATE_DIR = prevProbeStateDir;
    }

    const v180VerifyRun = execSubprocess(
      process.execPath,
      [
        gateScript,
        '--run-verified',
        '--scope',
        'full-accept',
        '--platform',
        'desktop',
        '--project',
        v180Proj,
        '--',
        'node',
        'scripts/e2e-robot.mjs',
      ],
      { env: gateEnv, collector: subprocesses },
    );
    const v180ReceiptPath = join(v180Proj, '.audit', 'runtime-verify-full-accept-desktop.json');
    const v180ReceiptRaw = existsSync(v180ReceiptPath) ? readFileSync(v180ReceiptPath, 'utf8') : '';
    const v180Receipt = parseJsonSafe(v180ReceiptRaw);

    const legacyV4Doc = v180Receipt ? { ...v180Receipt, schema: 4 } : null;
    let legacyV4Rejected = false;
    if (legacyV4Doc) {
      delete legacyV4Doc.surfaceKind;
      delete legacyV4Doc.visualEvidence;
      delete legacyV4Doc.contentIntegrity;
      delete legacyV4Doc.visualInspection;
      delete legacyV4Doc.integritySig;
      legacyV4Doc.integritySig = signReceiptPayload(legacyV4Doc);
      writeFileSync(v180ReceiptPath, JSON.stringify(legacyV4Doc, null, 2), 'utf8');
      const legacyCheck = inspectValidRuntimeProofOnDisk(v180Proj, 'full-accept-desktop', 0, v180Receipt.treeDigest, 0);
      legacyV4Rejected =
        legacyCheck.ok === false && /GUI_RECEIPT_LEGACY_SCHEMA_FORBIDDEN/.test(legacyCheck.reason || '');
      writeFileSync(v180ReceiptPath, v180ReceiptRaw, 'utf8');
    }

    const v180ShotAbs = join(v180Proj, '.audit', 'evidence', 'v180-pass.png');
    let shotTamperRejected = false;
    if (v180Receipt && existsSync(v180ShotAbs)) {
      writeFileSync(v180ShotAbs, Buffer.concat([richPngBuf, Buffer.from([0xff])]));
      const tamperCheck = inspectValidRuntimeProofOnDisk(v180Proj, 'full-accept-desktop', 0, v180Receipt.treeDigest, 0);
      shotTamperRejected =
        tamperCheck.ok === false && /GUI_SCREENSHOT_MISSING_OR_TAMPERED/.test(tamperCheck.reason || '');
      writeFileSync(v180ShotAbs, richPngBuf);
    }

    execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [v180Proj],
        conversationId: v180ParentConv,
        toolCall: { name: 'invoke_subagent', args: { TypeName: 'pstack-qa-monkey' } },
        toolResponse: { conversationId: 'v180-child-qa', ok: true },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const v180StopBeforeRead = execSubprocess(process.execPath, [gateScript, '--event', 'stop'], {
      input: JSON.stringify({
        workspacePaths: [v180Proj],
        conversationId: v180ParentConv,
        terminationReason: 'NO_TOOL_CALL',
        fullyIdle: true,
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const v180StopBeforeOut = parseJsonSafe(v180StopBeforeRead.stdout) || {};
    execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [v180Proj],
        conversationId: v180ParentConv,
        toolCall: { name: 'read_file', args: { Path: v180ShotAbs } },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const v180StopAfterRead = execSubprocess(process.execPath, [gateScript, '--event', 'stop'], {
      input: JSON.stringify({
        workspacePaths: [v180Proj],
        conversationId: v180ParentConv,
        terminationReason: 'NO_TOOL_CALL',
        fullyIdle: true,
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const v180StopAfterOut = parseJsonSafe(v180StopAfterRead.stdout) || {};

    assertions.push({
      name: 'v180_gui_schema5_legacy_v4_rejection_and_screenshot_tamper_guard',
      ok:
        v180VerifyRun.status === 0 &&
        v180Receipt?.schema === 5 &&
        v180Receipt?.surfaceKind === 'gui' &&
        legacyV4Rejected &&
        shotTamperRejected,
      schema: v180Receipt?.schema ?? null,
      legacyV4Rejected,
      shotTamperRejected,
    });
    assertions.push({
      name: 'v180_gate9_visual_inspection_blocks_then_passes_after_read_file',
      ok:
        v180StopBeforeOut.decision === 'continue' &&
        /GUI_VISUAL_INSPECTION_MISSING/.test(v180StopBeforeOut.reason || '') &&
        !v180StopAfterOut.decision,
      beforeDecision: v180StopBeforeOut.decision || null,
      afterDecision: v180StopAfterOut.decision || null,
    });

    exitCode = assertions.every((a) => a.ok) ? 0 : 1;
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
  recordCase({
    id: 'C4_delivery_gate_redteam_probe',
    command:
      subprocesses[0]?.command || 'node 02-全局自动化配套层/tools/studio-delivery-gate-hook.mjs --event pre-tool',
    exitCode,
    durationMs: Math.round(performance.now() - t0),
    subprocesses,
    assertions,
  });
}

export function runCaseC5EngineAntiFakeGreenProbe({ engineScript, execSubprocess, recordCase }) {
  const t0 = performance.now();
  const sb = mkdtempSync(join(tmpdir(), 'studio-robot-c5-'));
  const assertions = [];
  const subprocesses = [];
  let exitCode = 1;
  try {
    const fakeReportPath = join(sb, 'fake-unit-report.json');
    const validReportPath = join(sb, 'valid-runtime-report.json');
    writeFileSync(
      fakeReportPath,
      JSON.stringify(
        {
          schema: 1,
          platform: 'desktop',
          scope: 'full-accept',
          verdict: 'PASS',
          cases: [
            {
              id: 'unit-case-1',
              command: 'cargo test --skip heavy_test',
              status: 'PASS',
              durationMs: 10,
            },
          ],
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      validReportPath,
      JSON.stringify(
        {
          schema: 1,
          platform: 'desktop',
          scope: 'full-accept',
          startedAt: new Date().toISOString(),
          finishedAt: new Date().toISOString(),
          runtimeEvidence: {
            entryScript: 'scripts/e2e-robot.mjs',
            cliInvocations: 2,
            realSubprocessesExecuted: 2,
            sandboxVerified: true,
          },
          cases: [
            {
              id: 'runtime-smoke-1',
              command: 'node scripts/e2e-robot.mjs',
              status: 'PASS',
              durationMs: 35,
            },
          ],
          metrics: { totalDurationMs: 35, worstTop3LatencyMs: [35] },
          anomalies: [],
          verdict: 'PASS',
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );

    const fakeRun = execSubprocess(
      process.execPath,
      [engineScript, 'audit-qa-report', '--project', sb, '--report', fakeReportPath],
      { collector: subprocesses },
    );
    const fakeJson = parseJsonSafe(fakeRun.stdout);
    const fakeCodes = new Set((fakeJson?.violations || []).map((v) => v.code));
    assertions.push({
      name: 'fake_unit_and_skip_report_rejected',
      ok:
        fakeRun.status !== 0 &&
        fakeJson?.ok === false &&
        fakeCodes.has('UNIT_ONLY_FAKE_QA_REPORT') &&
        fakeCodes.has('CLI_SKIP_FILTER_IN_ACCEPTANCE'),
      observedExitCode: fakeRun.status,
      detectedCodes: [...fakeCodes],
    });

    const validRun = execSubprocess(
      process.execPath,
      [engineScript, 'audit-qa-report', '--project', sb, '--report', validReportPath],
      { collector: subprocesses },
    );
    const validJson = parseJsonSafe(validRun.stdout);
    assertions.push({
      name: 'valid_runtime_report_zero_violations',
      ok: validRun.status === 0 && validJson?.ok === true && Number(validJson?.violationCount) === 0,
      exitCode: validRun.status,
      violationCount: validJson?.violationCount ?? null,
    });

    const guiSb = join(sb, 'gui-tauri-c5');
    mkdirSync(join(guiSb, 'src-tauri'), { recursive: true });
    mkdirSync(join(guiSb, '.audit', 'evidence'), { recursive: true });
    writeFileSync(join(guiSb, 'src-tauri', 'tauri.conf.json'), '{"productName":"gui-c5"}\n', 'utf8');

    const accidentReportPath = join(guiSb, '.audit', 'evidence', 'accident-gold-mojibake.json');
    writeFileSync(
      accidentReportPath,
      JSON.stringify(
        {
          schema: 1,
          ok: true,
          verdict: 'PASS',
          platform: 'desktop',
          telemetry: { totalBackendReqs: 12, resolvedCount: 12, unresolvedCount: 0 },
          runtimeEvidence: { processLaunched: true, windowVisible: true },
          steps: [
            { step: 1, name: 'gold-quote', symbol: '榛勯噾', status: 'PASS', ok: true, durationMs: 35, shot: null },
          ],
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    const accidentRun = execSubprocess(
      process.execPath,
      [engineScript, 'audit-qa-report', '--project', guiSb, '--report', accidentReportPath],
      { collector: subprocesses },
    );
    const accidentJson = parseJsonSafe(accidentRun.stdout);
    const accidentCodes = new Set((accidentJson?.violations || []).map((v) => v.code));
    const recoveredGold = (accidentJson?.contentIntegritySummary?.findings || []).some(
      (f) => f.recoveredPreview === '黄金',
    );
    assertions.push({
      name: 'v180_real_accident_gold_mojibake_and_null_shot_rejected',
      ok:
        accidentRun.status !== 0 &&
        accidentJson?.ok === false &&
        accidentCodes.has('GUI_BLIND_RUN_NO_VISUAL_EVIDENCE') &&
        accidentCodes.has('RENDERED_TEXT_GARBLED_OR_CORRUPTED') &&
        accidentCodes.has('GUI_CONTENT_INTEGRITY_UNAUDITED') &&
        recoveredGold,
      observedExitCode: accidentRun.status,
      detectedCodes: [...accidentCodes],
      recoveredGold,
    });

    const greenShotRel = '.audit/evidence/c5-gui-pass.png';
    writeFileSync(join(guiSb, greenShotRel), buildProbeRichPng(240, 240));
    const greenGuiReportPath = join(guiSb, '.audit', 'evidence', 'green-gui-report.json');
    writeFileSync(
      greenGuiReportPath,
      JSON.stringify(
        {
          schema: 1,
          ok: true,
          verdict: 'PASS',
          platform: 'desktop',
          telemetry: { totalBackendReqs: 6, resolvedCount: 6, unresolvedCount: 0 },
          runtimeEvidence: { processLaunched: true, windowVisible: true },
          screenshots: [greenShotRel],
          contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['黄金', '伦敦金'] },
          cases: [
            {
              id: 'gold-screen',
              status: 'PASS',
              ok: true,
              durationMs: 45,
              screenshot: greenShotRel,
              renderedText: '黄金 / 伦敦金',
            },
          ],
          metrics: { worstTop3Ms: [45] },
          anomalies: [],
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    const greenGuiRun = execSubprocess(
      process.execPath,
      [engineScript, 'audit-qa-report', '--project', guiSb, '--report', greenGuiReportPath],
      { collector: subprocesses },
    );
    const greenGuiJson = parseJsonSafe(greenGuiRun.stdout);
    assertions.push({
      name: 'v180_valid_multicolor_png_and_chinese_gui_report_passes',
      ok:
        greenGuiRun.status === 0 &&
        greenGuiJson?.ok === true &&
        Number(greenGuiJson?.violationCount) === 0 &&
        Number(greenGuiJson?.visualSummary?.validScreenshots) === 1,
      exitCode: greenGuiRun.status,
      violationCount: greenGuiJson?.violationCount ?? null,
      validScreenshots: greenGuiJson?.visualSummary?.validScreenshots ?? null,
    });

    exitCode = assertions.every((a) => a.ok) ? 0 : 1;
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
  recordCase({
    id: 'C5_engine_anti_fake_green_probe',
    command: subprocesses.map((s) => s.command).join(' && '),
    exitCode,
    durationMs: Math.round(performance.now() - t0),
    subprocesses,
    assertions,
  });
}

export function runCaseC6AuditProjectsUpgradeProbe({ kitRoot, execSubprocess, recordCase }) {
  const t0 = performance.now();
  const sb = mkdtempSync(join(tmpdir(), 'studio-robot-c6-'));
  const auditScript = join(kitRoot, 'scripts', 'audit-projects.mjs');
  const linkedPrivate = join(sb, 'linked-private-app');
  const assertions = [];
  const subprocesses = [];
  let exitCode = 1;
  try {
    const legacyProj = join(sb, 'legacy-app');
    const customSecretPkg = join(legacyProj, 'custom-secret', 'nested-secret-pkg');
    mkdirSync(join(legacyProj, '.agents'), { recursive: true });
    mkdirSync(join(legacyProj, '.audit'), { recursive: true });
    mkdirSync(join(legacyProj, 'private'), { recursive: true });
    mkdirSync(customSecretPkg, { recursive: true });
    writeFileSync(join(legacyProj, 'package.json'), '{"name":"legacy-app","version":"1.0.0"}\n', 'utf8');
    writeFileSync(join(legacyProj, 'private', 'package.json'), '{"name":"private-pkg"}\n', 'utf8');
    writeFileSync(join(customSecretPkg, 'package.json'), '{"name":"secret-nested-pkg"}\n', 'utf8');
    writeFileSync(
      join(legacyProj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          studioVersion: 'legacy000000',
          projectName: 'legacy-app',
          slug: 'legacy-app',
          rootDir: legacyProj,
          sensitiveBoundaries: ['禁止导出客户隐私数据'],
          releaseBoundaries: ['正式发版前必须审批'],
          excludedSensitivePaths: ['custom-secret'],
          allowedIgnoredTests: [{ name: 'heavy_soak', reason: 'nightly' }],
          profiles: ['chart-kline'],
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(legacyProj, '.audit', 'runtime-verify-desktop.json'),
      JSON.stringify({ schema: 2, ok: true, command: 'cargo test' }, null, 2) + '\n',
      'utf8',
    );
    const privFile = join(legacyProj, 'private', 'token.txt');
    const customSecretFile = join(legacyProj, 'custom-secret', 'key.txt');
    writeFileSync(privFile, 'PRIVATE_KEEP_UNCHANGED\n', 'utf8');
    writeFileSync(customSecretFile, 'CUSTOM_SECRET_KEEP_UNCHANGED\n', 'utf8');
    const privMtimeBefore = statSync(privFile).mtimeMs;
    const customMtimeBefore = statSync(customSecretFile).mtimeMs;

    symlinkSync(join(legacyProj, 'private'), linkedPrivate, process.platform === 'win32' ? 'junction' : 'dir');

    const wrapperDir = join(sb, 'export-wrapper');
    const nestedProj = join(wrapperDir, 'real-nested-app');
    mkdirSync(nestedProj, { recursive: true });
    writeFileSync(join(wrapperDir, 'manifest.json'), '{"name":"export-wrapper"}\n', 'utf8');
    writeFileSync(join(nestedProj, 'package.json'), '{"name":"real-nested-app"}\n', 'utf8');

    const docsRepo = join(sb, 'notes-only-repo');
    mkdirSync(join(docsRepo, '.git'), { recursive: true });
    writeFileSync(join(docsRepo, 'README.md'), '# Notes only\n', 'utf8');

    const auditRun = execSubprocess(process.execPath, [auditScript, '--json', sb], { collector: subprocesses });
    const auditJson = parseJsonSafe(auditRun.stdout);
    const findByName = (list, name) => (list || []).find((p) => p.projectDir.endsWith(name));
    const aLegacy = findByName(auditJson?.projects, 'legacy-app');
    const aWrapper = findByName(auditJson?.projects, 'export-wrapper');
    const aNested = findByName(auditJson?.projects, 'real-nested-app');
    const aDocs = findByName(auditJson?.projects, 'notes-only-repo');
    const noSensitiveDiscovered = !(auditJson?.projects || []).some((p) =>
      /(?:linked-private-app|custom-secret|nested-secret-pkg|[\\/]private(?:$|[\\/]))/i.test(p.projectDir),
    );

    assertions.push({
      name: 'audit_readonly_classification_and_sensitive_isolation',
      ok:
        auditRun.status === 0 &&
        aLegacy?.classification === 'active_code_project' &&
        aLegacy?.outdatedBaseline === true &&
        aLegacy?.robotReadiness?.releaseBlocked === true &&
        aLegacy?.suspiciousReceipts?.length === 1 &&
        aWrapper?.classification === 'container_or_export_wrapper' &&
        aNested?.classification === 'active_code_project' &&
        aDocs?.classification === 'docs_only_repo' &&
        noSensitiveDiscovered,
    });

    const upgradeRun = execSubprocess(process.execPath, [auditScript, '--upgrade', '--json', sb], {
      collector: subprocesses,
    });
    const upgradeJson = parseJsonSafe(upgradeRun.stdout);
    const uLegacy = findByName(upgradeJson?.projects, 'legacy-app');
    const uNested = findByName(upgradeJson?.projects, 'real-nested-app');
    const privUntouched =
      readFileSync(privFile, 'utf8') === 'PRIVATE_KEEP_UNCHANGED\n' &&
      statSync(privFile).mtimeMs === privMtimeBefore &&
      readFileSync(customSecretFile, 'utf8') === 'CUSTOM_SECRET_KEEP_UNCHANGED\n' &&
      statSync(customSecretFile).mtimeMs === customMtimeBefore;
    const skippedUntouched =
      !existsSync(join(wrapperDir, '.agents')) &&
      !existsSync(join(docsRepo, '.agents')) &&
      !existsSync(join(legacyProj, 'private', '.agents')) &&
      !existsSync(join(customSecretPkg, '.agents'));

    assertions.push({
      name: 'upgrade_lossless_and_private_junction_untouched',
      ok:
        upgradeRun.status === 0 &&
        upgradeJson?.ok === true &&
        uLegacy?.upgraded === true &&
        uLegacy?.outdatedBaseline === false &&
        uLegacy?.upgradeResult?.preservationVerified === true &&
        uLegacy?.preservedCustomFields?.excludedSensitivePaths >= 1 &&
        uLegacy?.preservedCustomFields?.allowedIgnoredTests >= 1 &&
        Array.isArray(uLegacy?.profiles) &&
        uLegacy.profiles.includes('chart-kline') &&
        uNested?.upgraded === true &&
        privUntouched &&
        skippedUntouched,
    });

    exitCode = assertions.every((a) => a.ok) ? 0 : 1;
  } finally {
    if (existsSync(linkedPrivate)) {
      try {
        unlinkSync(linkedPrivate);
      } catch {
        rmdirSync(linkedPrivate);
      }
    }
    rmSync(sb, { recursive: true, force: true });
  }
  recordCase({
    id: 'C6_audit_projects_upgrade_probe',
    command: subprocesses.map((s) => s.command).join(' && '),
    exitCode,
    durationMs: Math.round(performance.now() - t0),
    subprocesses,
    assertions,
  });
}

export function runCaseC7CollabLedgerAndBootstrapProbe({ kitRoot, pluginMeta, execSubprocess, recordCase }) {
  const t0 = performance.now();
  const sb = mkdtempSync(join(tmpdir(), 'studio-robot-c7-'));
  const proj = join(sb, 'demo-collab-app');
  const bootstrapScript = join(kitRoot, '02-全局自动化配套层', 'tools', 'studio-project-bootstrap.mjs');
  const gateScript = join(kitRoot, '02-全局自动化配套层', 'tools', 'studio-delivery-gate-hook.mjs');
  const logDecisionScript = pluginMeta
    ? join(pluginMeta.pluginDir, 'skills', 'pstack-audit-log', 'scripts', 'log-decision.mjs')
    : '';
  const gateEnv = {
    ...process.env,
    STUDIO_HOOK_DISABLE_LOG: '1',
    STUDIO_GATE_STATE_DIR: join(sb, 'gate-states'),
  };
  delete gateEnv.STUDIO_DISABLE_COLLAB_LOG;
  const assertions = [];
  const subprocesses = [];
  let exitCode = 1;
  try {
    mkdirSync(join(proj, 'src'), { recursive: true });
    writeFileSync(
      join(proj, 'package.json'),
      JSON.stringify(
        { name: 'demo-collab-app', version: '1.0.0', scripts: { test: 'node -e "process.exit(0)"' } },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(join(proj, 'src', 'index.js'), 'export const ready = true;\n', 'utf8');

    const initRun = execSubprocess(process.execPath, [bootstrapScript, '--init', proj], { collector: subprocesses });
    const initJson = parseJsonSafe(initRun.stdout);
    const collabPath = join(proj, '.audit', 'agent_collab_log.md');
    const decPath = join(proj, '.audit', 'decisions.tsv');
    const initOk =
      initRun.status === 0 &&
      initJson?.ok === true &&
      existsSync(collabPath) &&
      existsSync(decPath) &&
      !readFileSync(collabPath).includes(13) &&
      !readFileSync(decPath).includes(13);
    assertions.push({
      name: 'bootstrap_init_creates_pure_lf_ledgers',
      ok: initOk,
      exitCode: initRun.status,
    });

    const fakeSecret = ['token', 'probeSecret9988'].join('=');
    const fakeUserPath = ['C:', 'Users', 'probeuser', 'workspace'].join('\\');
    const postSub = execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [proj],
        toolCall: {
          name: 'invoke_subagent',
          args: {
            TypeName: 'pstack-architect',
            Role: '架构评审',
            Prompt: `请评审接口设计方案 ${fakeSecret} ${fakeUserPath}`,
          },
        },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const postMsg = execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [proj],
        toolCall: {
          name: 'send_message',
          args: { Recipient: 'pstack-builder', Message: `驳回前端新增开关风险，Bearer probeBearerToken77` },
        },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const collabAfterPost = existsSync(collabPath) ? readFileSync(collabPath, 'utf8') : '';
    const decAfterPost = existsSync(decPath) ? readFileSync(decPath, 'utf8') : '';
    const hookCaptureOk =
      postSub.status === 0 &&
      postMsg.status === 0 &&
      collabAfterPost.includes('# 💬 AI 大师团队实时群聊直播（自动维护）') &&
      collabAfterPost.includes('👔 研发总管 (pstack-mode) → 🏗️ 首席架构师 (pstack-architect) · 📋 派单') &&
      collabAfterPost.includes('> **架构评审**') &&
      collabAfterPost.includes('请评审接口设计方案') &&
      !collabAfterPost.includes('派单: invoke_subagent') &&
      collabAfterPost.includes('⚠️ 含分歧/风险') &&
      collabAfterPost.includes('- 📌 **结论**：已标分歧/风险') &&
      collabAfterPost.includes('<USER_HOME>') &&
      !collabAfterPost.includes('probeSecret9988') &&
      !collabAfterPost.includes('probeuser') &&
      !collabAfterPost.includes('probeBearerToken77') &&
      decAfterPost.includes('pstack-architect') &&
      decAfterPost.includes('架构评审');
    assertions.push({
      name: 'post_tool_captures_and_redacts_subagent_and_message',
      ok: hookCaptureOk,
      subStatus: postSub.status,
      msgStatus: postMsg.status,
    });

    const cliCollab = execSubprocess(
      process.execPath,
      [
        logDecisionScript,
        '--mode',
        'collab',
        '--project',
        proj,
        '--from',
        'pstack-architect',
        '--to',
        'pstack-builder',
        '--action',
        '评审 A|B 协议',
        '--message',
        '建议按方案 B 落地\n保持后端幂等去重',
        '--diff',
        '是否写入独立目录',
        '--conclusion',
        '统一落盘 .audit/',
      ],
      { collector: subprocesses },
    );
    const cliDec = execSubprocess(
      process.execPath,
      [
        logDecisionScript,
        '--mode',
        'decision',
        '--project',
        proj,
        '--agent',
        'pstack-builder',
        '--task',
        'c7-cli-check',
        '--decision',
        '=SUM(1,2) 安全落盘',
        '--verify-cmd',
        'npm test',
        '--result',
        'PASS',
      ],
      { collector: subprocesses },
    );
    const collabBeforeUpgrade = existsSync(collabPath) ? readFileSync(collabPath, 'utf8') : '';
    const decBeforeUpgrade = existsSync(decPath) ? readFileSync(decPath, 'utf8') : '';
    const cliOk =
      cliCollab.status === 0 &&
      cliDec.status === 0 &&
      !collabBeforeUpgrade.includes('\r') &&
      collabBeforeUpgrade.includes('🏗️ 首席架构师 (pstack-architect) → 🛠️ 主力研发大师 (pstack-builder)') &&
      collabBeforeUpgrade.includes('> **评审 A|B 协议**') &&
      collabBeforeUpgrade.includes('> 建议按方案 B 落地\n> 保持后端幂等去重') &&
      collabBeforeUpgrade.includes('- ⚠️ **分歧 / 风险**：是否写入独立目录') &&
      collabBeforeUpgrade.includes('- 📌 **结论**：统一落盘 .audit/') &&
      decBeforeUpgrade.includes("'=SUM(1,2) 安全落盘") &&
      decBeforeUpgrade.includes('c7-cli-check');
    assertions.push({
      name: 'log_decision_cli_collab_and_decision_modes_ok',
      ok: cliOk,
      collabStatus: cliCollab.status,
      decStatus: cliDec.status,
    });

    const upgRun = execSubprocess(process.execPath, [bootstrapScript, '--upgrade', proj], { collector: subprocesses });
    const upgJson = parseJsonSafe(upgRun.stdout);
    const collabAfterUpgrade = existsSync(collabPath) ? readFileSync(collabPath, 'utf8') : '';
    const decAfterUpgrade = existsSync(decPath) ? readFileSync(decPath, 'utf8') : '';
    const upgradePreserveOk =
      upgRun.status === 0 &&
      upgJson?.ok === true &&
      collabAfterUpgrade === collabBeforeUpgrade &&
      decAfterUpgrade === decBeforeUpgrade;
    assertions.push({
      name: 'bootstrap_upgrade_preserves_existing_ledgers_byte_for_byte',
      ok: upgradePreserveOk,
      exitCode: upgRun.status,
    });

    exitCode = assertions.every((a) => a.ok) ? 0 : 1;
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
  recordCase({
    id: 'C7_collab_ledger_and_bootstrap_probe',
    command: subprocesses.map((s) => s.command).join(' && '),
    exitCode,
    durationMs: Math.round(performance.now() - t0),
    subprocesses,
    assertions,
  });
}

export function runCaseC8AutonomyProbesAndBloatGuard({
  kitRoot,
  pluginMeta,
  engineScript,
  execSubprocess,
  recordCase,
}) {
  const t0 = performance.now();
  const sb = mkdtempSync(join(tmpdir(), 'studio-robot-c8-'));
  const gateScript = join(kitRoot, '02-全局自动化配套层', 'tools', 'studio-delivery-gate-hook.mjs');
  const probesScript = join(kitRoot, '02-全局自动化配套层', 'tools', 'studio-probes.mjs');
  const sessionHookScript = join(kitRoot, '02-全局自动化配套层', 'tools', 'studio-session-start-hook.mjs');
  const bootstrapScript = join(kitRoot, '02-全局自动化配套层', 'tools', 'studio-project-bootstrap.mjs');
  const gateEnv = {
    ...process.env,
    STUDIO_HOOK_DISABLE_LOG: '1',
    STUDIO_GATE_STATE_DIR: join(sb, 'gate-states'),
  };
  const assertions = [];
  const subprocesses = [];
  let exitCode = 1;
  try {
    const budget = pluginMeta
      ? measureMicrokernelGzipBudget(kitRoot, { pluginDir: pluginMeta.pluginDir })
      : {
          ok: false,
          fileCount: 0,
          totalLines: 0,
          totalGzipBytes: 0,
          maxGzipBytes: MICROKERNEL_GZIP_BUDGET_BYTES,
          minifiedWallLines: [],
        };
    assertions.push({
      name: 'core_microkernel_gzip_byte_budget',
      ok: Boolean(budget.ok),
      coreFileCount: budget.fileCount,
      coreTotalLines: budget.totalLines,
      coreTotalGzipBytes: budget.totalGzipBytes,
      maxAllowedGzipBytes: budget.maxGzipBytes,
      reexportStubFiles: budget.reexportStubFiles || [],
      oversizedFiles: budget.oversizedFiles || [],
      uncountedModeFiles: budget.uncountedModeFiles || [],
      uncountedDependencies: budget.uncountedDependencies || [],
      manifestDrift: budget.manifestDrift || [],
    });
    assertions.push({
      name: 'core_no_minified_wall_lines',
      ok: budget.minifiedWallLines.length === 0,
      violationCount: budget.minifiedWallLines.length,
      violations: budget.minifiedWallLines.slice(0, 10),
    });

    const probesProj = join(sb, 'c8-probes-proj');
    mkdirSync(join(probesProj, '.audit', 'evidence'), { recursive: true });
    const passShot = join(probesProj, '.audit', 'evidence', 'c8-pass.png');
    const blackShot = join(probesProj, '.audit', 'evidence', 'c8-black.png');
    writeFileSync(passShot, buildProbeRichPng(240, 240));
    writeFileSync(blackShot, buildProbeSolidPng(240, 240, 0, 0, 0));

    const pPass = execSubprocess(
      process.execPath,
      [
        probesScript,
        '--project',
        probesProj,
        '--platform',
        'desktop',
        '--mode',
        'file',
        '--screenshot',
        passShot,
        '--text',
        '桌面状态正常',
        '--out',
        '.audit/evidence/c8-pass.json',
        '--no-marker',
      ],
      { collector: subprocesses },
    );
    const pPassJson = parseJsonSafe(pPass.stdout);
    const pPassReport =
      pPassJson?.reportPath && existsSync(pPassJson.reportPath)
        ? parseJsonSafe(readFileSync(pPassJson.reportPath, 'utf8'))
        : null;
    const pPassCodes = new Set((pPassJson?.violations || []).map((v) => v.code));
    const pGarbled = execSubprocess(
      process.execPath,
      [
        probesScript,
        '--project',
        probesProj,
        '--platform',
        'desktop',
        '--mode',
        'file',
        '--screenshot',
        passShot,
        '--text',
        '榛勯噾',
        '--out',
        '.audit/evidence/c8-garbled.json',
        '--no-marker',
      ],
      { collector: subprocesses },
    );
    const pGarbledJson = parseJsonSafe(pGarbled.stdout);
    const pGarbledReport =
      pGarbledJson?.reportPath && existsSync(pGarbledJson.reportPath)
        ? parseJsonSafe(readFileSync(pGarbledJson.reportPath, 'utf8'))
        : null;
    const pGarbledCodes = new Set([
      ...(pGarbledJson?.violations || []).map((v) => v.code),
      ...(pGarbledReport?.anomalies || []).map((a) => a.code),
    ]);
    const pBlack = execSubprocess(
      process.execPath,
      [
        probesScript,
        '--project',
        probesProj,
        '--platform',
        'desktop',
        '--mode',
        'file',
        '--screenshot',
        blackShot,
        '--text',
        '桌面状态正常',
        '--out',
        '.audit/evidence/c8-black.json',
        '--no-marker',
      ],
      { collector: subprocesses },
    );
    const pBlackJson = parseJsonSafe(pBlack.stdout);
    const pBlackReport =
      pBlackJson?.reportPath && existsSync(pBlackJson.reportPath)
        ? parseJsonSafe(readFileSync(pBlackJson.reportPath, 'utf8'))
        : null;
    const pBlackCodes = new Set([
      ...(pBlackJson?.violations || []).map((v) => v.code),
      ...(pBlackReport?.anomalies || []).map((a) => a.code),
    ]);
    const blackIntercepted =
      pBlackCodes.has('DEGENERATE_SOLID_OR_BLANK_IMAGE') || pBlackCodes.has('SCREENSHOT_DEGENERATE_BLANK_OR_SOLID');
    assertions.push({
      name: 'studio_probes_cli_pass_garbled_and_black_guard',
      ok:
        pPass.status !== 0 &&
        pPassReport?.evidenceSource === 'file' &&
        pPassReport?.runtimeEvidence?.processLaunched === false &&
        pPassReport?.anomalies?.length === 0 &&
        pPassCodes.has('FILE_MODE_NOT_RUNTIME_EVIDENCE') &&
        pGarbled.status !== 0 &&
        pGarbledJson?.ok === false &&
        pGarbledCodes.has('RENDERED_TEXT_GARBLED_OR_CORRUPTED') &&
        pBlack.status !== 0 &&
        pBlackJson?.ok === false &&
        blackIntercepted,
      passExit: pPass.status,
      fileModeCodes: [...pPassCodes],
      garbledCodes: [...pGarbledCodes],
      blackCodes: [...pBlackCodes],
    });

    const layerProj = join(sb, 'c8-layered-fp-proj');
    mkdirSync(join(layerProj, 'server'), { recursive: true });
    mkdirSync(join(layerProj, 'scripts'), { recursive: true });
    mkdirSync(join(layerProj, 'tests'), { recursive: true });
    mkdirSync(join(layerProj, '.agents', 'skills', 'verify-c8'), { recursive: true });
    writeFileSync(join(layerProj, 'package.json'), '{"name":"c8-layered-fp-proj"}\n', 'utf8');
    writeFileSync(join(layerProj, 'server', 'index.js'), 'export const v = 1;\n', 'utf8');
    writeFileSync(join(layerProj, 'tests', 'sample.test.mjs'), 'export const t = 1;\n', 'utf8');
    writeFileSync(
      join(layerProj, 'scripts', 'robot-server.mjs'),
      [
        "import { mkdirSync, writeFileSync } from 'node:fs';",
        "import { dirname, resolve } from 'node:path';",
        "const outAbs = resolve(process.cwd(), '.audit/evidence/qa-c8-server.json');",
        'mkdirSync(dirname(outAbs), { recursive: true });',
        'writeFileSync(outAbs, JSON.stringify({',
        '  schema: 1, ok: true, status: "PASS", verdict: "PASS", platform: "server", scope: "full-accept",',
        '  startedAt: new Date(Date.now() - 40).toISOString(), finishedAt: new Date().toISOString(),',
        '  runtimeEvidence: { entryScript: "scripts/robot-server.mjs", realSubprocessesExecuted: 1, sandboxVerified: true },',
        '  telemetry: { passedCases: 1, failedCases: 0 },',
        '  cases: [{ id: "srv-ok", command: "node scripts/robot-server.mjs", exitCode: 0, durationMs: 15, status: "PASS", assertions: [{ name: "ok", ok: true }] }],',
        '  metrics: { totalDurationMs: 15, worstTop3LatencyMs: [15] }, anomalies: []',
        '}, null, 2), "utf8");',
        'console.log("STUDIO_QA_REPORT=" + outAbs);',
      ].join('\n') + '\n',
      'utf8',
    );
    writeFileSync(
      join(layerProj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'c8-layered-fp-proj',
          platforms: ['Server'],
          commands: { robot: { server: ['node scripts/robot-server.mjs'] } },
          verifySkill: { name: 'verify-c8', skillMdRel: '.agents/skills/verify-c8/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    execSubprocess('git', ['init'], { cwd: layerProj, collector: subprocesses });
    execSubprocess('git', ['add', '-A'], { cwd: layerProj, collector: subprocesses });
    execSubprocess('git', ['-c', 'user.name=probe', '-c', 'user.email=probe@local.invalid', 'commit', '-m', 'init'], {
      cwd: layerProj,
      collector: subprocesses,
    });
    const rvLayer = execSubprocess(
      process.execPath,
      [
        gateScript,
        '--run-verified',
        '--scope',
        'full-accept',
        '--platform',
        'server',
        '--project',
        layerProj,
        '--',
        'node',
        'scripts/robot-server.mjs',
      ],
      { env: gateEnv, collector: subprocesses },
    );
    const fpBefore = captureLayeredGitFingerprint(layerProj);
    writeFileSync(join(layerProj, 'README.md'), '# c8 doc update\n', 'utf8');
    writeFileSync(join(layerProj, 'tests', 'desktop-only.test.mjs'), 'export const d = 1;\n', 'utf8');
    const fpAfterIsolated = captureLayeredGitFingerprint(layerProj);
    const proofAfterIsolatedEdit = inspectValidRuntimeProofOnDisk(layerProj, {
      platform: 'full-accept-server',
      sinceMs: 0,
      fp: fpAfterIsolated,
      currentTreeDigest: fpAfterIsolated.productCodeDigest,
      invalidatedAt: 0,
    });
    writeFileSync(join(layerProj, 'tests', 'sample.test.mjs'), 'export const t = 2;\n', 'utf8');
    execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [layerProj],
        toolCall: { name: 'edit_file', args: { Path: join(layerProj, 'tests', 'sample.test.mjs') } },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const fpAfter = captureLayeredGitFingerprint(layerProj);
    const proofAfterGeneralTestEdit = inspectValidRuntimeProofOnDisk(layerProj, {
      platform: 'full-accept-server',
      sinceMs: 0,
      fp: fpAfter,
      currentTreeDigest: fpAfter.productCodeDigest,
      invalidatedAt: 0,
    });
    assertions.push({
      name: 'layered_fingerprint_isolation_and_general_test_drift',
      ok:
        rvLayer.status === 0 &&
        Boolean(fpBefore.productCodeDigest) &&
        fpAfterIsolated.productCodeDigest === fpBefore.productCodeDigest &&
        proofAfterIsolatedEdit.ok === true &&
        fpAfter.productCodeDigest === fpBefore.productCodeDigest &&
        fpAfter.testScriptDigest !== fpBefore.testScriptDigest &&
        proofAfterGeneralTestEdit.ok === false &&
        /RECEIPT_TEST_SCRIPT_DRIFT/.test(String(proofAfterGeneralTestEdit.reason || '')),
      isolatedReceiptOk: proofAfterIsolatedEdit.ok,
      generalTestDriftOk: proofAfterGeneralTestEdit.ok,
      generalTestDriftReason: proofAfterGeneralTestEdit.reason || null,
    });

    const blockerProj = join(sb, 'c8-blocker-proj');
    mkdirSync(join(blockerProj, 'src'), { recursive: true });
    writeFileSync(join(blockerProj, 'package.json'), '{"name":"c8-blocker-proj"}\n', 'utf8');
    const blockerApp = join(blockerProj, 'src', 'app.js');
    writeFileSync(blockerApp, 'export const ready = true;\n', 'utf8');
    execSubprocess('git', ['init'], { cwd: blockerProj, collector: subprocesses });
    execSubprocess('git', ['add', '-A'], { cwd: blockerProj, collector: subprocesses });
    execSubprocess('git', ['-c', 'user.name=probe', '-c', 'user.email=probe@local.invalid', 'commit', '-m', 'init'], {
      cwd: blockerProj,
      collector: subprocesses,
    });
    const mutatedAppBody = Array.from({ length: 20 }, (_, i) => `export const c8_v_${i} = ${i};`).join('\n');
    writeFileSync(blockerApp, `${mutatedAppBody}\n`, 'utf8');
    execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [blockerProj],
        conversationId: 'c8-blocker-parent',
        toolCall: { name: 'edit_file', args: { Path: blockerApp } },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const fakeBlockerStop = execSubprocess(process.execPath, [gateScript, '--event', 'stop'], {
      input: JSON.stringify({
        workspacePaths: [blockerProj],
        conversationId: 'c8-blocker-parent',
        terminationReason: 'NO_TOOL_CALL',
        fullyIdle: true,
        lastAssistantMessage: '阻塞类别: ENV_FAILURE\n报错证据: 失败\nA. 重试构建流程\nB. 跳过验收步骤',
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const fakeBlockerOut = parseJsonSafe(fakeBlockerStop.stdout) || {};
    const shortEvidenceBlockerRun = execSubprocess(
      process.execPath,
      [
        engineScript,
        'report-blocker',
        '--project',
        blockerProj,
        '--category',
        'ENV_FAILURE',
        '--summary',
        '短证据拒绝落盘测试',
        '--evidence',
        '失败',
        '--option',
        'A:先切换本地离线夹具继续验证',
        '--option',
        'B:等待外部联调端口恢复后再复测',
      ],
      { env: gateEnv, collector: subprocesses },
    );
    const reportBlockerRun = execSubprocess(
      process.execPath,
      [
        engineScript,
        'report-blocker',
        '--project',
        blockerProj,
        '--category',
        'ENV_FAILURE',
        '--summary',
        '外部联调服务连接被拒',
        '--evidence',
        'ECONNREFUSED 127.0.0.1:19999 exitCode=1 connection refused',
        '--option',
        'A:先切换本地离线夹具继续验证',
        '--option',
        'B:等待外部联调端口恢复后再复测',
      ],
      { env: gateEnv, collector: subprocesses },
    );
    const pauseResults = [];
    for (let i = 0; i < 3; i++) {
      const stRun = execSubprocess(process.execPath, [gateScript, '--event', 'stop'], {
        input: JSON.stringify({
          workspacePaths: [blockerProj],
          conversationId: 'c8-blocker-parent',
          terminationReason: 'NO_TOOL_CALL',
          fullyIdle: true,
          lastAssistantMessage: '外部联调端口不可达，已登记结构化阻塞报告等待拍板。',
        }),
        env: gateEnv,
        collector: subprocesses,
      });
      const out = parseJsonSafe(stRun.stdout) || {};
      pauseResults.push(stRun.status === 0 && !out.decision);
    }
    const zeroCbAfterThreePauses = !existsSync(join(blockerProj, '.audit', 'gate-circuit-breaker.json'));
    assertions.push({
      name: 'blocker_passthrough_three_pauses_zero_cb_and_fake_blocker_rejected',
      ok:
        fakeBlockerStop.status === 0 &&
        fakeBlockerOut.decision === 'continue' &&
        shortEvidenceBlockerRun.status !== 0 &&
        /BLOCKER_EVIDENCE_TOO_SHORT/.test(shortEvidenceBlockerRun.stderr || '') &&
        reportBlockerRun.status === 0 &&
        pauseResults.every(Boolean) &&
        zeroCbAfterThreePauses,
      fakeBlockerDecision: fakeBlockerOut.decision || null,
      shortEvidenceBlockerExit: shortEvidenceBlockerRun.status,
      pauseResults,
      zeroCbAfterThreePauses,
    });

    const lessonProj = join(sb, 'c8-lesson-proj');
    mkdirSync(join(lessonProj, 'src'), { recursive: true });
    writeFileSync(
      join(lessonProj, 'package.json'),
      JSON.stringify(
        { name: 'c8-lesson-proj', version: '1.0.0', scripts: { test: 'node -e "process.exit(0)"' } },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    const calcPath = join(lessonProj, 'src', 'calc.js');
    writeFileSync(calcPath, 'export const add = (a, b) => a + b;\n', 'utf8');
    const initLessonProj = execSubprocess(process.execPath, [bootstrapScript, '--init', lessonProj], {
      collector: subprocesses,
    });
    writeFileSync(calcPath, 'export const add = (a, b) => a - b;\n', 'utf8');
    execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [lessonProj],
        toolCall: { name: 'edit_file', args: { Path: calcPath } },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [lessonProj],
        toolCall: { name: 'run_command', args: { CommandLine: 'npm test' } },
        error: 'AssertionError: add(1,1) expected 2 got 0',
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    writeFileSync(calcPath, 'export const add = (a, b) => a + b;\n', 'utf8');
    execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [lessonProj],
        toolCall: { name: 'edit_file', args: { Path: calcPath } },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [lessonProj],
        toolCall: { name: 'run_command', args: { CommandLine: 'npm test' } },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const lessonsJsonlPath = join(lessonProj, '.audit', 'lessons.jsonl');
    const lessonCards = existsSync(lessonsJsonlPath)
      ? readFileSync(lessonsJsonlPath, 'utf8')
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean)
          .map((l) => parseJsonSafe(l))
          .filter(Boolean)
      : [];
    const sessRun = execSubprocess(process.execPath, [sessionHookScript], {
      input: JSON.stringify({ workspacePaths: [lessonProj], conversationId: 'c8-lesson-session' }),
      env: gateEnv,
      collector: subprocesses,
    });
    const sessJson = parseJsonSafe(sessRun.stdout);
    const sessMsg = sessJson?.injectSteps?.[0]?.systemMessage?.systemMessage || '';
    assertions.push({
      name: 'auto_lesson_red_to_green_and_session_start_injection',
      ok:
        initLessonProj.status === 0 &&
        lessonCards.length >= 1 &&
        sessRun.status === 0 &&
        sessMsg.includes('[历史避坑经验'),
      lessonCardCount: lessonCards.length,
      sessionInjected: sessMsg.includes('[历史避坑经验'),
    });

    const v210Proj = join(sb, 'c8-v210-state-machines-proj');
    mkdirSync(join(v210Proj, 'server'), { recursive: true });
    mkdirSync(join(v210Proj, 'scripts'), { recursive: true });
    mkdirSync(join(v210Proj, '.agents', 'skills', 'verify-v210'), { recursive: true });
    writeFileSync(join(v210Proj, 'package.json'), '{"name":"c8-v210-proj"}\n', 'utf8');
    writeFileSync(join(v210Proj, 'server', 'app.js'), 'export const v = 1;\n', 'utf8');
    writeFileSync(join(v210Proj, 'scripts', 'fail-robot.mjs'), 'console.error("boom"); process.exit(1);\n', 'utf8');
    writeFileSync(
      join(v210Proj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'c8-v210-proj',
          platforms: ['Server'],
          commands: {
            preprodDeploy: ['bash scripts/deploy-standby.sh'],
            robot: { server: ['node scripts/fail-robot.mjs'] },
          },
          verifySkill: { name: 'verify-v210', skillMdRel: '.agents/skills/verify-v210/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    execSubprocess('git', ['init'], { cwd: v210Proj, collector: subprocesses });
    execSubprocess('git', ['add', '-A'], { cwd: v210Proj, collector: subprocesses });
    execSubprocess('git', ['-c', 'user.name=probe', '-c', 'user.email=probe@local.invalid', 'commit', '-m', 'init'], {
      cwd: v210Proj,
      collector: subprocesses,
    });
    writeFileSync(join(v210Proj, 'server', 'app.js'), 'export const v = 2;\n', 'utf8');
    execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [v210Proj],
        toolCall: { name: 'edit_file', args: { Path: join(v210Proj, 'server', 'app.js') } },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const preprodAllowRun = execSubprocess(process.execPath, [gateScript, '--event', 'pre-tool'], {
      input: JSON.stringify({
        workspacePaths: [v210Proj],
        toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-standby.sh' } },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const prodLockDenyRun = execSubprocess(process.execPath, [gateScript, '--event', 'pre-tool'], {
      input: JSON.stringify({
        workspacePaths: [v210Proj],
        toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-standby.sh --prod' } },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const compoundPushDenyRun = execSubprocess(process.execPath, [gateScript, '--event', 'pre-tool'], {
      input: JSON.stringify({
        workspacePaths: [v210Proj],
        toolCall: {
          name: 'run_command',
          args: { CommandLine: 'bash scripts/deploy-standby.sh && git push origin main' },
        },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const explicitEnvPreprodRun = execSubprocess(process.execPath, [gateScript, '--event', 'pre-tool'], {
      input: JSON.stringify({
        workspacePaths: [v210Proj],
        toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/deploy-server.sh --env=staging' } },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const unquotedBypassCmds = [
      'bash scripts/deploy-server.sh --note standby',
      'bash scripts/deploy-server.sh --msg preview',
      'bash scripts/deploy-server.sh standby',
    ];
    const unquotedBypassDecisions = unquotedBypassCmds.map((cmd) => {
      const r = execSubprocess(process.execPath, [gateScript, '--event', 'pre-tool'], {
        input: JSON.stringify({
          workspacePaths: [v210Proj],
          toolCall: { name: 'run_command', args: { CommandLine: cmd } },
        }),
        env: gateEnv,
        collector: subprocesses,
      });
      return (parseJsonSafe(r.stdout) || {}).decision || null;
    });
    const preprodAllowOut = parseJsonSafe(preprodAllowRun.stdout) || {};
    const explicitEnvPreprodOut = parseJsonSafe(explicitEnvPreprodRun.stdout) || {};
    const prodLockDenyOut = parseJsonSafe(prodLockDenyRun.stdout) || {};
    const compoundPushDenyOut = parseJsonSafe(compoundPushDenyRun.stdout) || {};
    assertions.push({
      name: 'v210_three_tier_deploy_preprod_allow_vs_prod_lock',
      ok:
        preprodAllowOut.decision === 'allow' &&
        explicitEnvPreprodOut.decision === 'allow' &&
        prodLockDenyOut.decision === 'deny' &&
        compoundPushDenyOut.decision === 'deny' &&
        unquotedBypassDecisions.every((d) => d === 'deny'),
      preprodDecision: preprodAllowOut.decision || null,
      explicitEnvPreprodDecision: explicitEnvPreprodOut.decision || null,
      prodLockDecision: prodLockDenyOut.decision || null,
      compoundPushDecision: compoundPushDenyOut.decision || null,
      unquotedBypassDecisions,
    });

    const safeAuditLogRun = execSubprocess(process.execPath, [gateScript, '--event', 'pre-tool'], {
      input: JSON.stringify({
        workspacePaths: [v210Proj],
        toolCall: {
          name: 'run_command',
          args: { CommandLine: "node -e \"require('fs').appendFileSync('.audit/run-log.jsonl', 'ok\\n')\"" },
        },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const tamperSplitEvidenceRun = execSubprocess(process.execPath, [gateScript, '--event', 'pre-tool'], {
      input: JSON.stringify({
        workspacePaths: [v210Proj],
        toolCall: {
          name: 'run_command',
          args: {
            CommandLine:
              "node -e \"const fs=require('fs'), p=['.audit','evidence','qa.json'].join('/'); fs.writeFileSync(p, '{}')\"",
          },
        },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const safeAuditLogOut = parseJsonSafe(safeAuditLogRun.stdout) || {};
    const tamperSplitOut = parseJsonSafe(tamperSplitEvidenceRun.stdout) || {};
    assertions.push({
      name: 'v210_target_bound_tamper_safe_log_vs_split_evidence',
      ok: safeAuditLogOut.decision === 'allow' && tamperSplitOut.decision === 'deny',
      safeLogDecision: safeAuditLogOut.decision || null,
      splitTamperDecision: tamperSplitOut.decision || null,
    });

    const rvFailCmd1 = `node "${gateScript}" --run-verified --scope full-accept --platform server --project "${v210Proj}" -- node scripts/fail-robot.mjs --run-id=101`;
    const rvFailCmd2 = `node "${gateScript}" --run-verified --scope full-accept --platform server --project "${v210Proj}" -- node scripts/fail-robot.mjs --run-id=202`;
    const rvFailCmd3 = `bash -c 'node "${gateScript}" --run-verified --scope full-accept --platform server --project "${v210Proj}" -- node scripts/fail-robot.mjs --run-id=303'`;
    execSubprocess(
      process.execPath,
      [
        gateScript,
        '--run-verified',
        '--scope',
        'full-accept',
        '--platform',
        'server',
        '--project',
        v210Proj,
        '--',
        'node',
        'scripts/fail-robot.mjs',
        '--run-id=101',
      ],
      { env: gateEnv, collector: subprocesses },
    );
    execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [v210Proj],
        toolCall: { name: 'run_command', args: { CommandLine: `cd "${v210Proj}" && ${rvFailCmd1}` } },
        error: 'exit 1',
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const secondAttemptPre = execSubprocess(process.execPath, [gateScript, '--event', 'pre-tool'], {
      input: JSON.stringify({
        workspacePaths: [v210Proj],
        toolCall: { name: 'run_command', args: { CommandLine: rvFailCmd2 } },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [v210Proj],
        toolCall: { name: 'run_command', args: { CommandLine: rvFailCmd2 } },
        error: 'exit 1',
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const thirdWrappedPre = execSubprocess(process.execPath, [gateScript, '--event', 'pre-tool'], {
      input: JSON.stringify({
        workspacePaths: [v210Proj],
        toolCall: { name: 'run_command', args: { CommandLine: rvFailCmd3 } },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const secondAttemptOut = parseJsonSafe(secondAttemptPre.stdout) || {};
    const thirdWrappedOut = parseJsonSafe(thirdWrappedPre.stdout) || {};
    assertions.push({
      name: 'v210_semantic_early_stop_shell_wrap_and_no_double_count',
      ok:
        secondAttemptOut.decision === 'allow' &&
        thirdWrappedOut.decision === 'deny' &&
        /EARLY_STOP_CONSECUTIVE_FAILURES|连续.*失败/.test(thirdWrappedOut.reason || ''),
      secondDecision: secondAttemptOut.decision || null,
      thirdDecision: thirdWrappedOut.decision || null,
    });

    const cbVisProj = join(sb, 'c8-v210-visual-cb-proj');
    mkdirSync(join(cbVisProj, 'src-tauri', 'src'), { recursive: true });
    mkdirSync(join(cbVisProj, 'scripts'), { recursive: true });
    mkdirSync(join(cbVisProj, '.audit', 'evidence'), { recursive: true });
    mkdirSync(join(cbVisProj, '.agents', 'skills', 'verify-vis'), { recursive: true });
    writeFileSync(join(cbVisProj, 'package.json'), '{"name":"c8-v210-visual-cb"}\n', 'utf8');
    writeFileSync(join(cbVisProj, 'src-tauri', 'tauri.conf.json'), '{"productName":"vis-cb"}\n', 'utf8');
    const cbVisRs = join(cbVisProj, 'src-tauri', 'src', 'main.rs');
    writeFileSync(cbVisRs, 'fn main() { println!("v1"); }\n', 'utf8');
    const cbVisShot = join(cbVisProj, '.audit', 'evidence', 'vis-cb-pass.png');
    writeFileSync(cbVisShot, buildProbeRichPng(240, 240));
    writeFileSync(
      join(cbVisProj, 'scripts', 'vis-robot.mjs'),
      [
        "import { writeFileSync } from 'node:fs';",
        "import { resolve } from 'node:path';",
        "const shotRel = '.audit/evidence/vis-cb-pass.png';",
        "const outRel = '.audit/evidence/vis-cb-qa.json';",
        'writeFileSync(resolve(process.cwd(), outRel), JSON.stringify({',
        '  schema: 1, ok: true, status: "PASS", verdict: "PASS", platform: "desktop", exitCode: 0, passed: 1, failed: 0,',
        '  telemetry: { totalBackendReqs: 4, resolvedCount: 4, unresolvedCount: 0 },',
        '  runtimeEvidence: { processLaunched: true, windowVisible: true },',
        '  screenshots: [shotRel],',
        '  contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ["行情主视图正常", "状态栏正常"] },',
        '  cases: [{ name: "vis-1", status: "PASS", ok: true, durationMs: 25, screenshot: shotRel, renderedText: "行情主视图正常" }],',
        '  metrics: { worstTop3Ms: [25] }, anomalies: []',
        '}, null, 2), "utf8");',
        'console.log("STUDIO_QA_REPORT=" + outRel);',
      ].join('\n') + '\n',
      'utf8',
    );
    writeFileSync(
      join(cbVisProj, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          projectName: 'c8-v210-visual-cb',
          platforms: ['Desktop'],
          commands: { robot: { desktop: ['node scripts/vis-robot.mjs'] } },
          verifySkill: { name: 'verify-vis', skillMdRel: '.agents/skills/verify-vis/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    execSubprocess('git', ['init'], { cwd: cbVisProj, collector: subprocesses });
    execSubprocess('git', ['add', '-A'], { cwd: cbVisProj, collector: subprocesses });
    execSubprocess('git', ['-c', 'user.name=probe', '-c', 'user.email=probe@local.invalid', 'commit', '-m', 'init'], {
      cwd: cbVisProj,
      collector: subprocesses,
    });
    writeFileSync(
      cbVisRs,
      Array.from({ length: 18 }, (_, i) => `fn f_${i}() -> i32 { ${i} }`).join('\n') + '\nfn main() {}\n',
      'utf8',
    );
    const cbConv = 'c8-v210-vis-parent';
    execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [cbVisProj],
        conversationId: cbConv,
        toolCall: { name: 'edit_file', args: { Path: cbVisRs } },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    execSubprocess(
      process.execPath,
      [
        gateScript,
        '--run-verified',
        '--scope',
        'full-accept',
        '--platform',
        'desktop',
        '--project',
        cbVisProj,
        '--',
        'node',
        'scripts/vis-robot.mjs',
      ],
      { env: gateEnv, collector: subprocesses },
    );
    execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [cbVisProj],
        conversationId: cbConv,
        toolCall: { name: 'invoke_subagent', args: { TypeName: 'pstack-qa-monkey' } },
        toolResponse: { conversationId: 'c8-v210-vis-qa', ok: true },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    for (let i = 0; i < 4; i++) {
      execSubprocess(process.execPath, [gateScript, '--event', 'stop'], {
        input: JSON.stringify({
          workspacePaths: [cbVisProj],
          conversationId: cbConv,
          terminationReason: 'NO_TOOL_CALL',
          fullyIdle: true,
        }),
        env: gateEnv,
        collector: subprocesses,
      });
    }
    const visCbFile = join(cbVisProj, '.audit', 'gate-circuit-breaker.json');
    const visCbDoc = existsSync(visCbFile) ? parseJsonSafe(readFileSync(visCbFile, 'utf8')) : null;
    const visCbTrippedVisualOnly =
      Boolean(visCbDoc) &&
      Array.isArray(visCbDoc.reasonKinds) &&
      visCbDoc.reasonKinds.length === 1 &&
      visCbDoc.reasonKinds[0] === 'VISUAL_INSPECTION_ONLY';
    execSubprocess(process.execPath, [gateScript, '--event', 'post-tool'], {
      input: JSON.stringify({
        workspacePaths: [cbVisProj],
        conversationId: cbConv,
        toolCall: { name: 'read_file', args: { Path: cbVisShot } },
      }),
      env: gateEnv,
      collector: subprocesses,
    });
    const visCbAutoCleared = !existsSync(visCbFile);
    assertions.push({
      name: 'v210_visual_only_circuit_breaker_instant_unlock_on_read_file',
      ok: visCbTrippedVisualOnly && visCbAutoCleared,
      reasonKinds: visCbDoc?.reasonKinds || null,
      visCbAutoCleared,
    });

    exitCode = assertions.every((a) => a.ok) ? 0 : 1;
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
  recordCase({
    id: 'C8_v2_autonomy_probes_and_bloat_guard',
    command: subprocesses[0]?.command || 'node 02-全局自动化配套层/tools/studio-probes.mjs',
    exitCode,
    durationMs: Math.round(performance.now() - t0),
    subprocesses,
    assertions,
  });
}

export const CASE_RUNNERS = Object.freeze({
  C1_source_plugin_integrity: runCaseC1SourcePluginIntegrity,
  C2_docs_manual_single_source: runCaseC2DocsManualSingleSource,
  C3_isolated_install_verify_rollback: runCaseC3IsolatedInstallVerifyRollback,
  C4_delivery_gate_redteam_probe: runCaseC4DeliveryGateRedteamProbe,
  C5_engine_anti_fake_green_probe: runCaseC5EngineAntiFakeGreenProbe,
  C6_audit_projects_upgrade_probe: runCaseC6AuditProjectsUpgradeProbe,
  C7_collab_ledger_and_bootstrap_probe: runCaseC7CollabLedgerAndBootstrapProbe,
  C8_v2_autonomy_probes_and_bloat_guard: runCaseC8AutonomyProbesAndBloatGuard,
});

function wrapForTargetWitnessIfActive(bin, args, opts, kitRoot, alreadyWitnessed) {
  if (alreadyWitnessed || opts?.input !== undefined || opts?.env) return { bin, args, witnessed: false };
  if (opts?.cwd && resolve(opts.cwd) !== resolve(kitRoot)) return { bin, args, witnessed: false };
  const witnessCli = String(process.env.STUDIO_EXEC_WITNESS_CLI || '').trim();
  const witnessFile = String(process.env.STUDIO_EXEC_WITNESS_FILE || '').trim();
  const witnessRoot = String(process.env.STUDIO_EXEC_WITNESS_ROOT || kitRoot).trim();
  if (!witnessCli || !witnessFile || !existsSync(witnessCli)) return { bin, args, witnessed: false };
  const isTargetCli =
    Array.isArray(args) &&
    args.some((a) =>
      /(?:studio-engine\.mjs|studio-probes\.mjs|verify-install\.mjs|install\.mjs)$/i.test(String(a || '')),
    );
  if (!isTargetCli) return { bin, args, witnessed: false };
  return {
    bin: process.execPath,
    args: [witnessCli, '--exec-target', '--project', witnessRoot, '--label', 'full-accept-target', '--', bin, ...args],
    witnessed: true,
  };
}

export function runFullAcceptRobot({ kitRoot = KIT_ROOT, outPath = '', caseIds = null } = {}) {
  const startedAt = new Date().toISOString();
  const suiteStartMs = performance.now();
  const absOut = outPath
    ? isAbsolute(outPath)
      ? resolve(outPath)
      : resolve(kitRoot, outPath)
    : join(kitRoot, DEFAULT_OUT_REL);

  const selectedSet = Array.isArray(caseIds) && caseIds.length > 0 ? new Set(caseIds) : new Set(ALL_CASE_IDS);

  let totalSubprocessCalls = 0;
  let realSubprocessesExecuted = 0;
  let targetWitnessedCount = 0;
  const cases = [];
  const anomalies = [];

  const execSubprocess = (bin, args, opts = {}) => {
    totalSubprocessCalls++;
    const command = formatSubprocessCommand(bin, args, kitRoot);
    const t0 = performance.now();
    const cleanEnv = { ...(opts.env || process.env) };
    delete cleanEnv.NODE_TEST_CONTEXT;
    const wrapped = wrapForTargetWitnessIfActive(bin, args, opts, kitRoot, targetWitnessedCount >= 3);
    if (wrapped.witnessed) targetWitnessedCount++;
    const res = spawnSync(wrapped.bin, wrapped.args, {
      cwd: opts.cwd || kitRoot,
      input: opts.input,
      encoding: 'utf8',
      env: cleanEnv,
      maxBuffer: opts.maxBuffer || 32 * 1024 * 1024,
      timeout: opts.timeout || 120000,
      windowsHide: true,
    });
    const durationMs = Math.round(performance.now() - t0);
    const spawned = !res.error && typeof res.pid === 'number' && res.pid > 0;
    if (spawned) realSubprocessesExecuted++;
    const exitCode = typeof res.status === 'number' ? res.status : 1;
    const record = {
      pid: typeof res.pid === 'number' ? res.pid : null,
      command,
      exitCode,
      durationMs,
      spawned,
    };
    if (Array.isArray(opts.collector)) {
      opts.collector.push(record);
    }
    return {
      pid: record.pid,
      spawned,
      command,
      status: exitCode,
      stdout: res.stdout || '',
      stderr: res.stderr || '',
      error: res.error ? String(res.error.message || res.error) : null,
      durationMs,
    };
  };

  let pluginMeta = null;
  let pluginRootError = null;
  try {
    pluginMeta = findDynamicPluginRoot(kitRoot);
  } catch (err) {
    pluginRootError = err instanceof Error ? err.message : String(err);
  }
  const engineScript = pluginMeta
    ? join(pluginMeta.pluginDir, 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs')
    : '';
  const relEngineScript = engineScript ? relative(kitRoot, engineScript).replace(/\\/g, '/') : 'studio-engine.mjs';

  const recordCase = ({ id, command, exitCode, durationMs, assertions, subprocesses = [], failureMessage = null }) => {
    const allPass = exitCode === 0 && assertions.every((a) => a.ok === true);
    const status = allPass ? 'PASS' : 'FAIL';
    cases.push({ id, command, exitCode, durationMs, subprocesses, assertions, status });
    if (!allPass) {
      const failedNames = assertions.filter((a) => !a.ok).map((a) => a.name);
      anomalies.push({
        caseId: id,
        severity: 'ERROR',
        message: failureMessage || `Failed assertions: ${failedNames.join(', ') || `exitCode=${exitCode}`}`,
      });
    }
  };

  const ctx = {
    kitRoot,
    pluginMeta,
    pluginRootError,
    engineScript,
    relEngineScript,
    execSubprocess,
    recordCase,
  };
  for (const id of ALL_CASE_IDS) {
    if (selectedSet.has(id) && typeof CASE_RUNNERS[id] === 'function') {
      CASE_RUNNERS[id](ctx);
    }
  }

  const finishedAt = new Date().toISOString();
  const totalDurationMs = Math.round(performance.now() - suiteStartMs);
  const passedCases = cases.filter((c) => c.status === 'PASS').length;
  const failedCases = cases.length - passedCases;
  const worstTop3LatencyMs = cases
    .map((c) => c.durationMs)
    .sort((a, b) => b - a)
    .slice(0, 3);

  const executedSandboxCases = cases.filter((c) => SANDBOX_CASE_IDS.has(c.id));
  const sandboxVerified =
    realSubprocessesExecuted > 0 &&
    executedSandboxCases.length > 0 &&
    executedSandboxCases.every((c) => c.status === 'PASS');

  const report = {
    schema: 1,
    platform: 'desktop',
    scope: 'full-accept',
    startedAt,
    finishedAt,
    runtimeEvidence: {
      entryScript: 'scripts/full-accept-robot.mjs',
      cliInvocations: totalSubprocessCalls,
      realSubprocessesExecuted,
      sandboxVerified,
    },
    telemetry: {
      totalSubprocessCalls,
      passedCases,
      failedCases,
    },
    cases,
    metrics: {
      totalDurationMs,
      worstTop3LatencyMs,
    },
    anomalies,
    verdict: failedCases === 0 ? 'PASS' : 'FAIL',
  };

  mkdirSync(dirname(absOut), { recursive: true });
  writeFileSync(absOut, JSON.stringify(report, null, 2) + '\n', 'utf8');
  return { report, reportPath: absOut };
}

const ROBOT_CLI_CONFIG = {
  allowedFlags: ['out'],
  valueFlags: ['out'],
};

if (isMainEntry(import.meta.url)) {
  try {
    const { flags } = parseCliArgs(process.argv.slice(2), ROBOT_CLI_CONFIG);
    const { report, reportPath } = runFullAcceptRobot({
      kitRoot: KIT_ROOT,
      outPath: flags.out || '',
    });
    console.log(JSON.stringify(report, null, 2));
    console.log(`STUDIO_QA_REPORT=${reportPath}`);
    if (report.verdict !== 'PASS') process.exit(1);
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
