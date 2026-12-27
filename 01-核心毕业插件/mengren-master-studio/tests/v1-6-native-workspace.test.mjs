import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { deflateSync } from 'node:zlib';
import {
  analyzeRequirementClauseSemantics,
  collectProjectSourceHashes,
  deferContractRequirements,
  discoverCargoWorkspaceMembers,
  evaluateTaskDelivery,
  extractReferencedTestRelPaths,
  extractVerifiableRequirements,
  freezeAndVerifyCandidate,
  generateOnePageContract,
  loadAllowedIgnoredTestRules,
  loadAndVerifyRequirementBindingManifest,
  matchesAllowedIgnoredTest,
  parseTestRunnerOutput,
  scanTestFileSourceMarkers,
  splitClausesRespectingBrackets,
} from '../skills/pstack-mode/scripts/studio-engine.mjs';

function detectRealCargoBin() {
  const candidates = [
    'cargo',
    join(
      process.env.USERPROFILE || process.env.HOME || '',
      '.cargo',
      'bin',
      process.platform === 'win32' ? 'cargo.exe' : 'cargo',
    ),
  ].filter(Boolean);
  return candidates.find((b) => spawnSync(b, ['--version'], { encoding: 'utf8', windowsHide: true }).status === 0) || null;
}
const REAL_CARGO_BIN = detectRealCargoBin();

const PLUGIN_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const ENGINE_SCRIPT = join(PLUGIN_ROOT, 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs');

function runEngineCli(args) {
  const cleanEnv = { ...process.env };
  delete cleanEnv.NODE_TEST_CONTEXT;
  const res = spawnSync(process.execPath, [ENGINE_SCRIPT, ...args], {
    env: cleanEnv,
    encoding: 'utf8',
    windowsHide: true,
  });
  let json = null;
  const raw = (res.stdout || '').trim() || (res.stderr || '').trim();
  try {
    json = JSON.parse(raw);
  } catch {}
  return { status: res.status, stdout: res.stdout, stderr: res.stderr, json };
}

function makeCrc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(makeCrc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function writeHealthyTestPng(filePath, width = 240, height = 240) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const stride = width * 4;
  const raw = Buffer.alloc(height * (1 + stride));
  for (let y = 0; y < height; y++) {
    const rowOff = y * (1 + stride);
    raw[rowOff] = 0;
    for (let x = 0; x < width; x++) {
      const p = rowOff + 1 + x * 4;
      raw[p] = (x * 3 + y) & 0xff;
      raw[p + 1] = (y * 5 + (x >> 1)) & 0xff;
      raw[p + 2] = ((x ^ y) * 7) & 0xff;
      raw[p + 3] = 255;
    }
  }
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const png = Buffer.concat([sig, pngChunk('IHDR', ihdr), pngChunk('IDAT', deflateSync(raw)), pngChunk('IEND', Buffer.alloc(0))]);
  writeFileSync(filePath, png);
  return filePath;
}

function makeHealthyQaReport(shotPath) {
  return {
    ok: true,
    status: 'PASS',
    telemetry: { totalBackendReqs: 12, resolvedCount: 12, unresolvedCount: 0, restPollCount: 0 },
    contentIntegrity: { checkedCount: 6, garbledCount: 0, samples: ['候选词已就绪', '桌面端视口正常'] },
    steps: [
      {
        name: 'chart_viewport_check',
        ok: true,
        filledRatio: 0.96,
        leftBlankRatio: 0.04,
        maskDelta: 0,
        maskVisible: false,
        screenshot: shotPath,
      },
    ],
  };
}

describe('v1.6.0 Native Multi-End & Cargo Workspace Governance Gates (1A~1F)', () => {
  it('1A: recursively ignores nested build caches (.gradle/.cxx/.next/.turbo/.pytest_cache) while preserving real source files', () => {
    const sb = mkdtempSync(join(tmpdir(), 'studio-v16-1a-'));
    try {
      mkdirSync(join(sb, 'apps', 'android_app', '.gradle', 'caches'), { recursive: true });
      mkdirSync(join(sb, 'apps', 'android_app', 'app', '.cxx', 'debug'), { recursive: true });
      mkdirSync(join(sb, 'apps', 'android_app', 'app', 'src'), { recursive: true });
      mkdirSync(join(sb, 'apps', 'web_app', '.next', 'server'), { recursive: true });
      mkdirSync(join(sb, 'apps', 'web_app', '.turbo'), { recursive: true });
      mkdirSync(join(sb, 'crates', 'voice_offline', '.pytest_cache'), { recursive: true });
      mkdirSync(join(sb, 'crates', 'voice_offline', 'src'), { recursive: true });
      mkdirSync(join(sb, 'bin'), { recursive: true });

      writeFileSync(join(sb, 'apps', 'android_app', '.gradle', 'caches', 'state.bin'), 'cache', 'utf8');
      writeFileSync(join(sb, 'apps', 'android_app', 'app', '.cxx', 'debug', 'ninja.log'), 'cache', 'utf8');
      writeFileSync(join(sb, 'apps', 'web_app', '.next', 'server', 'chunk.js'), 'cache', 'utf8');
      writeFileSync(join(sb, 'apps', 'web_app', '.turbo', 'meta.json'), '{}', 'utf8');
      writeFileSync(join(sb, 'crates', 'voice_offline', '.pytest_cache', 'lastfailed'), '{}', 'utf8');
      writeFileSync(join(sb, 'apps', 'android_app', 'app', 'src', 'Main.kt'), 'class Main {}\n', 'utf8');
      writeFileSync(join(sb, 'crates', 'voice_offline', 'src', 'lib.rs'), 'pub fn ping() -> i32 { 1 }\n', 'utf8');
      writeFileSync(join(sb, 'bin', 'tool.mjs'), 'console.log(1);\n', 'utf8');

      const hashes = collectProjectSourceHashes(sb);
      const keys = Object.keys(hashes);
      assert.ok(keys.includes('apps/android_app/app/src/Main.kt'));
      assert.ok(keys.includes('crates/voice_offline/src/lib.rs'));
      assert.ok(keys.includes('bin/tool.mjs'));
      assert.equal(keys.some((k) => k.includes('.gradle') || k.includes('.cxx') || k.includes('.next') || k.includes('.turbo') || k.includes('.pytest_cache')), false);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('1B: discovers Cargo Workspace members via globs/exclude and scans multi-crate tests with -p / --package / --manifest-path', () => {
    const sb = mkdtempSync(join(tmpdir(), 'studio-v16-1b-'));
    try {
      mkdirSync(join(sb, 'crates', 'voice_offline', 'src'), { recursive: true });
      mkdirSync(join(sb, 'crates', 'voice_offline', 'tests'), { recursive: true });
      mkdirSync(join(sb, 'crates', 'ime_demo', 'src', 'nested'), { recursive: true });
      mkdirSync(join(sb, 'crates', 'excluded_pkg', 'src'), { recursive: true });
      mkdirSync(join(sb, 'apps', 'desktop', 'desktop_app', 'src'), { recursive: true });

      writeFileSync(
        join(sb, 'Cargo.toml'),
        [
          '[workspace]',
          'resolver = "2"',
          '# comment with [brackets]',
          'members = [',
          '  "crates/*", # glob members',
          '  "apps/desktop/*",',
          ']',
          'exclude = ["crates/excluded_pkg"]',
          '',
        ].join('\n'),
        'utf8',
      );
      writeFileSync(join(sb, 'crates', 'voice_offline', 'Cargo.toml'), '[package]\nname = "voice-offline"\nversion = "0.1.0"\n', 'utf8');
      writeFileSync(
        join(sb, 'crates', 'voice_offline', 'src', 'lib.rs'),
        'pub fn decode_frame(x: i32) -> i32 { x + 1 }\n#[tokio::test]\nasync fn decode_ok() { assert_eq!(decode_frame(1), 2); }\n',
        'utf8',
      );
      writeFileSync(join(sb, 'crates', 'voice_offline', 'tests', 'pipeline.rs'), '#[test]\nfn pipeline_works() { assert!(true); }\n', 'utf8');

      writeFileSync(join(sb, 'crates', 'ime_demo', 'Cargo.toml'), '[package]\nname = "ime-demo"\nversion = "0.1.0"\n', 'utf8');
      writeFileSync(
        join(sb, 'crates', 'ime_demo', 'src', 'nested', 'state.rs'),
        '#[cfg(test)]\nmod tests { #[rstest]\nfn commit_ok() { assert_eq!(1, 1); } }\n',
        'utf8',
      );
      writeFileSync(join(sb, 'crates', 'ime_demo', 'src', 'plain.rs'), 'pub fn no_tests() -> i32 { 0 }\n', 'utf8');

      writeFileSync(join(sb, 'crates', 'excluded_pkg', 'Cargo.toml'), '[package]\nname = "excluded-pkg"\nversion = "0.1.0"\n', 'utf8');
      writeFileSync(join(sb, 'crates', 'excluded_pkg', 'src', 'lib.rs'), '#[test]\nfn should_not_scan() {}\n', 'utf8');

      writeFileSync(join(sb, 'apps', 'desktop', 'desktop_app', 'Cargo.toml'), '[package]\nname = "desktop-app"\nversion = "0.1.0"\n', 'utf8');
      writeFileSync(
        join(sb, 'apps', 'desktop', 'desktop_app', 'src', 'main.rs'),
        '#[test_case(1)]\nfn launch_ok(v: i32) { assert_eq!(v, 1); }\n',
        'utf8',
      );

      const ws = discoverCargoWorkspaceMembers(sb);
      assert.equal(ws.isWorkspace, true);
      assert.deepEqual(
        ws.members.map((m) => m.name).sort(),
        ['desktop-app', 'ime-demo', 'voice-offline'],
      );

      const allTests = extractReferencedTestRelPaths(sb, ['test'], 'cargo');
      assert.deepEqual(allTests.sort(), [
        'apps/desktop/desktop_app/src/main.rs',
        'crates/ime_demo/src/nested/state.rs',
        'crates/voice_offline/src/lib.rs',
        'crates/voice_offline/tests/pipeline.rs',
      ]);

      const filteredOne = extractReferencedTestRelPaths(sb, ['test', '-p', 'voice-offline'], 'cargo');
      assert.deepEqual(filteredOne.sort(), [
        'crates/voice_offline/src/lib.rs',
        'crates/voice_offline/tests/pipeline.rs',
      ]);

      const filteredTwo = extractReferencedTestRelPaths(sb, ['test', '--package=ime-demo', '--package', 'desktop-app'], 'cargo');
      assert.deepEqual(filteredTwo.sort(), [
        'apps/desktop/desktop_app/src/main.rs',
        'crates/ime_demo/src/nested/state.rs',
      ]);

      const explicitManifest = extractReferencedTestRelPaths(sb, ['test', '--manifest-path', 'crates/ime_demo/Cargo.toml'], 'cargo');
      assert.deepEqual(explicitManifest, ['crates/ime_demo/src/nested/state.rs']);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('1C: enforces explicit allowedIgnoredTests whitelist for Rust #[ignore] while rejecting non-whitelisted, wildcard, hidden, or unattributed ignores', () => {
    const sb = mkdtempSync(join(tmpdir(), 'studio-v16-1c-'));
    try {
      mkdirSync(join(sb, '.agents'), { recursive: true });
      mkdirSync(join(sb, 'crates', 'voice_offline', 'tests'), { recursive: true });
      mkdirSync(join(sb, 'crates', 'voice_offline', 'src'), { recursive: true });

      writeFileSync(
        join(sb, '.agents', 'studio-project.json'),
        JSON.stringify(
          {
            allowedIgnoredTests: [
              'bench_heavy_model_decode',
              { pattern: 'hardware_mic_', reason: 'requires physical microphone', match: 'prefix' },
              { pattern: '_gpu_soak', reason: 'requires GPU rig', match: 'suffix' },
              '*',
              'abc',
              { pattern: 'bad_glob_*', reason: 'invalid wildcard', match: 'exact' },
              { pattern: 'invalid_mode_test', reason: 'invalid mode', match: 'regex' },
            ],
          },
          null,
          2,
        ),
        'utf8',
      );

      const rules = loadAllowedIgnoredTestRules(sb);
      assert.equal(rules.length, 3);
      assert.equal(matchesAllowedIgnoredTest('voice::bench_heavy_model_decode', rules), true);
      assert.equal(matchesAllowedIgnoredTest('voice::hardware_mic_capture', rules), true);
      assert.equal(matchesAllowedIgnoredTest('voice::render_gpu_soak', rules), true);
      assert.equal(matchesAllowedIgnoredTest('voice::ordinary_unit_test', rules), false);

      const rsTestPath = join(sb, 'crates', 'voice_offline', 'tests', 'voice_test.rs');
      writeFileSync(
        join(sb, 'Cargo.toml'),
        '[workspace]\nmembers = ["crates/voice_offline"]\nresolver = "2"\n',
        'utf8',
      );
      writeFileSync(
        join(sb, 'crates', 'voice_offline', 'Cargo.toml'),
        '[package]\nname = "voice_offline"\nversion = "0.1.0"\nedition = "2021"\n',
        'utf8',
      );
      writeFileSync(
        join(sb, 'crates', 'voice_offline', 'src', 'lib.rs'),
        'pub fn decode_audio(ms: i32) -> i32 { ms * 2 }\n',
        'utf8',
      );
      writeFileSync(
        rsTestPath,
        [
          'use voice_offline::decode_audio;',
          '#[test]',
          'fn decode_audio_returns_double() {',
          '    assert_eq!(decode_audio(10), 20);',
          '}',
          '#[test]',
          '#[ignore = "requires 2GB offline model"]',
          'fn bench_heavy_model_decode() {',
          '    assert_eq!(decode_audio(5), 10);',
          '}',
          '',
        ].join('\n'),
        'utf8',
      );

      const scanned = scanTestFileSourceMarkers(rsTestPath);
      assert.deepEqual(scanned.ignoredCases, ['bench_heavy_model_decode']);
      assert.equal(scanned.unattributedIgnoreCount, 0);

      // N7: ordinary node script printing fake cargo stdout must NOT be classified as cargo runner
      const fakeParsed = parseTestRunnerOutput({
        cmd: process.execPath,
        args: ['mock-cargo.mjs', 'ok'],
        stdout: 'running 2 tests\ntest voice_offline::decode_audio_returns_double ... ok\ntest result: ok. 1 passed; 0 failed; 1 ignored;\n',
        exitCode: 0,
      });
      assert.equal(fakeParsed.runnerKind, 'none');

      // Pure cargo parser tests for hidden & rogue ignores
      const hiddenParsed = parseTestRunnerOutput({
        cmd: 'cargo',
        args: ['test'],
        stdout: 'running 3 tests\ntest voice_offline::decode_audio_returns_double ... ok\ntest voice_offline::bench_heavy_model_decode ... ignored\ntest result: ok. 1 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 0.01s\n',
        exitCode: 0,
      });
      assert.equal(hiddenParsed.runnerKind, 'cargo');
      assert.equal(hiddenParsed.skipCount, 2);
      assert.equal(hiddenParsed.skippedCases.length, 1);

      const rogueParsed = parseTestRunnerOutput({
        cmd: 'cargo',
        args: ['test'],
        stdout: 'running 2 tests\ntest voice_offline::decode_audio_returns_double ... ok\ntest voice_offline::rogue_skipped_case ... ignored\ntest result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s\n',
        exitCode: 0,
      });
      assert.deepEqual(rogueParsed.skippedCases, ['voice_offline::rogue_skipped_case']);

      if (REAL_CARGO_BIN) {
        spawnSync(REAL_CARGO_BIN, ['generate-lockfile', '--offline'], { cwd: sb, encoding: 'utf8', windowsHide: true });
        const taskId = 'v16-ignore-ok';
        generateOnePageContract({
          projectDir: sb,
          taskId,
          plainRequest: '修复 decode_audio 输入 10 返回 20',
        });

        const okRes = freezeAndVerifyCandidate({
          projectDir: sb,
          taskId,
          verifyCmd: REAL_CARGO_BIN,
          verifyArgs: ['test', '--offline', '--locked', '-p', 'voice_offline'],
        });
        assert.equal(okRes.ok, true, JSON.stringify(okRes));
        assert.equal(okRes.testSummary.runnerKind, 'cargo');
        assert.equal(okRes.testSummary.unexpectedSkipCount, 0);
        assert.ok(okRes.testSummary.allowedIgnoredCases.includes('bench_heavy_model_decode'));

        const deliv = evaluateTaskDelivery({ projectDir: sb, taskId });
        assert.equal(deliv.ok, true, JSON.stringify(deliv));
        assert.equal(deliv.code, 'DELIVERY_QUALIFIED');

        writeFileSync(
          rsTestPath,
          'use voice_offline::decode_audio;\n#[test]\n#[ignore]\nfn unwhitelisted_skip() { assert_eq!(1, 1); }\n#[test]\nfn decode_audio_returns_double() { assert_eq!(decode_audio(10), 20); }\n',
          'utf8',
        );
        const staticBlocked = freezeAndVerifyCandidate({
          projectDir: sb,
          taskId,
          verifyCmd: REAL_CARGO_BIN,
          verifyArgs: ['test', '--offline', '--locked', '-p', 'voice_offline'],
        });
        assert.equal(staticBlocked.ok, false);
        assert.equal(staticBlocked.code, 'VERIFY_SKIPPED_OR_TODO_REJECTED');
        assert.ok(staticBlocked.unexpectedStaticIgnores.some((x) => x.endsWith('unwhitelisted_skip')));
      }

      writeFileSync(rsTestPath, '#[ignore]\nconst NOT_A_FN: i32 = 1;\n', 'utf8');
      const unattr = scanTestFileSourceMarkers(rsTestPath);
      assert.equal(unattr.unattributedIgnoreCount, 1);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('1D: removes hard >1000 file rejection via focused sandbox copy set in large monorepos', () => {
    const sb = mkdtempSync(join(tmpdir(), 'studio-v16-1d-'));
    try {
      mkdirSync(join(sb, 'src'), { recursive: true });
      mkdirSync(join(sb, 'tests'), { recursive: true });
      writeFileSync(join(sb, 'package.json'), '{"name":"large-demo","type":"module"}\n', 'utf8');
      writeFileSync(join(sb, 'src', 'helper.mjs'), 'export function normText(s) { return String(s || "").trim(); }\n', 'utf8');
      writeFileSync(
        join(sb, 'src', 'clean.mjs'),
        'import { normText } from "./helper.mjs";\nexport function cleanItems(xs) { return [...new Set(xs.map(normText).filter(Boolean))]; }\n',
        'utf8',
      );
      writeFileSync(
        join(sb, 'tests', 'clean.test.mjs'),
        [
          'import assert from "node:assert/strict";',
          'import test from "node:test";',
          'import { cleanItems } from "../src/clean.mjs";',
          'test("cleanItems filters blanks and deduplicates", () => {',
          '  assert.deepEqual(cleanItems([" a ", "", "b", "a", "   "]), ["a", "b"]);',
          '});',
          '',
        ].join('\n'),
        'utf8',
      );

      for (let g = 0; g < 11; g++) {
        const dir = join(sb, 'packages', `mod-${String(g).padStart(2, '0')}`);
        mkdirSync(dir, { recursive: true });
        for (let f = 0; f < 100; f++) {
          writeFileSync(join(dir, `f-${String(f).padStart(3, '0')}.txt`), 'x\n', 'utf8');
        }
      }

      const frozen = collectProjectSourceHashes(sb);
      assert.ok(Object.keys(frozen).length > 1050);

      const taskId = 'v16-large-repo';
      generateOnePageContract({
        projectDir: sb,
        taskId,
        plainRequest: '修复 cleanItems 过滤空白项并且去重',
      });
      const verify = freezeAndVerifyCandidate({
        projectDir: sb,
        taskId,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'tests/clean.test.mjs'],
      });
      assert.equal(verify.ok, true, JSON.stringify(verify));

      const delivery = evaluateTaskDelivery({ projectDir: sb, taskId });
      assert.equal(delivery.ok, true, JSON.stringify(delivery));
      assert.equal(delivery.code, 'DELIVERY_QUALIFIED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('1E: cleans Chinese product-word & list-number false positives, extracts enhanced Rust assertions, and enforces Engineering Binding Manifest', () => {
    const sem = analyzeRequirementClauseSemantics({
      id: 'REQ-1',
      clause: '1. 修复重复出现 3 遍的抖动问题，连续超时阈值必须大于 500 毫秒',
      kind: 'functional_goal',
    });
    assert.deepEqual(sem.numericAnchors, [500]);

    const sb = mkdtempSync(join(tmpdir(), 'studio-v16-1e-'));
    try {
      mkdirSync(join(sb, 'crates', 'ime_demo', 'tests'), { recursive: true });
      mkdirSync(join(sb, 'crates', 'ime_demo', 'src'), { recursive: true });
      mkdirSync(join(sb, '.audit'), { recursive: true });

      const rsTest = join(sb, 'crates', 'ime_demo', 'tests', 'ime_test.rs');
      writeFileSync(
        join(sb, 'Cargo.toml'),
        '[workspace]\nmembers = ["crates/ime_demo"]\nresolver = "2"\n',
        'utf8',
      );
      writeFileSync(
        join(sb, 'crates', 'ime_demo', 'Cargo.toml'),
        '[package]\nname = "ime_demo"\nversion = "0.1.0"\nedition = "2021"\n',
        'utf8',
      );
      writeFileSync(
        join(sb, 'crates', 'ime_demo', 'src', 'lib.rs'),
        'pub fn commit_text(s: &str) -> &str { if s.is_empty() { panic!("empty"); } s }\n',
        'utf8',
      );
      writeFileSync(
        rsTest,
        [
          'use ime_demo::commit_text;',
          'fn assert_ime_committed(a: &str, b: &str) { assert_eq!(a, b); }',
          '#[test]',
          'fn test_enhanced_macros() {',
          '    let res = commit_text("hello");',
          '    debug_assert_eq!(res, "hello");',
          '    assert!(matches!(res, "hello"));',
          '    assert_ime_committed(res, "hello");',
          '}',
          '#[test]',
          '#[should_panic]',
          'fn test_invalid_panics() {',
          '    commit_text("");',
          '}',
          '',
        ].join('\n'),
        'utf8',
      );

      if (!REAL_CARGO_BIN) {
        return;
      }

      spawnSync(REAL_CARGO_BIN, ['generate-lockfile', '--offline'], { cwd: sb, encoding: 'utf8', windowsHide: true });
      const nativeTaskId = 'v16-native-clean-01';
      generateOnePageContract({
        projectDir: sb,
        taskId: nativeTaskId,
        plainRequest: '1. 修复 IME 按 Shift 切回英文时 Chrome 重复出现 3 遍的异常，调用 commit_text 输出稳定',
      });
      const nativeVerify = freezeAndVerifyCandidate({
        projectDir: sb,
        taskId: nativeTaskId,
        verifyCmd: REAL_CARGO_BIN,
        verifyArgs: ['test', '--offline', '--locked', '-p', 'ime_demo'],
      });
      assert.equal(nativeVerify.ok, true, JSON.stringify(nativeVerify));
      const nativeDelivery = evaluateTaskDelivery({ projectDir: sb, taskId: nativeTaskId });
      assert.equal(nativeDelivery.ok, true, JSON.stringify(nativeDelivery));
      const reqEv = JSON.parse(readFileSync(nativeDelivery.requirementEvidencePath, 'utf8'));
      assert.ok(reqEv.extractedAssertionCount >= 4, `expected >=4 extracted Rust assertions, got ${reqEv.extractedAssertionCount}`);
      assert.ok(reqEv.requirements['REQ-1'].boundAssertions.length >= 1);

      const taskId = 'v16-binding-01';
      generateOnePageContract({
        projectDir: sb,
        taskId,
        plainRequest: '修复输入法候选提交稳定，同时验证桌面端视口铺满渲染，并且保证离线回执通过',
      });
      const verify = freezeAndVerifyCandidate({
        projectDir: sb,
        taskId,
        verifyCmd: REAL_CARGO_BIN,
        verifyArgs: ['test', '--offline', '--locked', '-p', 'ime_demo'],
      });
      assert.equal(verify.ok, true, JSON.stringify(verify));

      const receiptPath = join(sb, '.audit', 'runtime-receipt-ime.json');
      writeFileSync(
        receiptPath,
        JSON.stringify({ ok: true, exitCode: 0, manifestSha256: verify.manifestSha256, treeDigest: 'sha256-valid-digest-001' }),
        'utf8',
      );
      const qaShotPath = join(sb, '.audit', 'qa-ime-viewport.png');
      writeHealthyTestPng(qaShotPath);
      const qaPath = join(sb, '.audit', 'qa-ime-report.json');
      writeFileSync(qaPath, JSON.stringify(makeHealthyQaReport('.audit/qa-ime-viewport.png'), null, 2), 'utf8');

      const bindingsPath = join(sb, '.audit', `requirement-bindings-${taskId}.json`);
      writeFileSync(
        bindingsPath,
        JSON.stringify(
          {
            schema: 1,
            taskId,
            contractRevision: 99,
            bindings: [{ reqId: 'REQ-1', testCases: ['test_enhanced_macros'], testFiles: ['crates/ime_demo/tests/ime_test.rs'] }],
          },
          null,
          2,
        ),
        'utf8',
      );
      const revMismatch = evaluateTaskDelivery({ projectDir: sb, taskId });
      assert.equal(revMismatch.ok, false);
      assert.equal(revMismatch.code, 'DELIVERY_BINDING_MANIFEST_INVALID');

      writeFileSync(
        bindingsPath,
        JSON.stringify(
          {
            schema: 1,
            taskId,
            contractRevision: 1,
            bindings: [{ reqId: 'REQ-1', note: 'manual check only' }],
          },
          null,
          2,
        ),
        'utf8',
      );
      const noteOnly = evaluateTaskDelivery({ projectDir: sb, taskId });
      assert.equal(noteOnly.ok, false);
      assert.equal(noteOnly.code, 'DELIVERY_BINDING_MANIFEST_INVALID');

      writeFileSync(
        bindingsPath,
        JSON.stringify(
          {
            schema: 1,
            taskId,
            contractRevision: 1,
            bindings: [
              {
                reqId: 'REQ-1',
                testCases: ['test_enhanced_macros'],
                testFiles: ['crates/ime_demo/tests/ime_test.rs'],
                businessFiles: ['crates/ime_demo/src/lib.rs'],
                platforms: ['windows-desktop'],
              },
              {
                reqId: 'REQ-2',
                qaReports: ['.audit/qa-ime-report.json'],
                platforms: ['windows-desktop'],
              },
              {
                reqId: 'REQ-3',
                runtimeReceipts: ['.audit/runtime-receipt-ime.json'],
                platforms: ['windows-desktop'],
              },
            ],
          },
          null,
          2,
        ),
        'utf8',
      );

      const cliOk = runEngineCli(['verify-delivery', '--project', sb, '--task-id', taskId, '--bindings', bindingsPath]);
      assert.equal(cliOk.status, 0, cliOk.stdout + cliOk.stderr);
      assert.equal(cliOk.json.code, 'DELIVERY_QUALIFIED');
      assert.equal(cliOk.json.requirementBindings['REQ-1'].verificationSource, 'engineering_binding_manifest');
      assert.equal(cliOk.json.requirementBindings['REQ-2'].verificationSource, 'engineering_binding_manifest');
      assert.equal(cliOk.json.requirementBindings['REQ-3'].verificationSource, 'engineering_binding_manifest');

      const checkFn = loadAndVerifyRequirementBindingManifest({
        root: sb,
        auditDir: join(sb, '.audit'),
        taskId,
        contract: { taskId, revision: 1 },
        passDoc: JSON.parse(readFileSync(verify.verifyResultPath, 'utf8')),
        allExecutedFiles: ['crates/ime_demo/tests/ime_test.rs'],
        allPassedCases: ['test_enhanced_macros', 'test_invalid_panics'],
      });
      assert.equal(checkFn.ok, true);
      assert.equal(checkFn.verifiedByReqId.size, 3);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('1F: protects bracketed clauses from splitting, supports DEFERRED phased delivery via intake --defer, and rejects all-deferred contracts', () => {
    const pieces = splitClausesRespectingBrackets(
      '修复桌面端输入法（按 Shift 切换、长按不重复，并且保留英文状态），安卓端等之后第二阶段再做',
    );
    assert.equal(pieces.length, 2);
    assert.equal(pieces[0], '修复桌面端输入法（按 Shift 切换、长按不重复，并且保留英文状态）');
    assert.equal(pieces[1], '安卓端等之后第二阶段再做');

    const extracted = extractVerifiableRequirements(
      '修复桌面端 cleanItems 过滤空白项（包含全角空格、制表符以及换行），安卓端等之后第二阶段再适配',
      'standard-delivery',
      ['windows-desktop', 'android'],
    );
    assert.equal(extracted.length, 2);
    assert.equal(extracted[0].status, 'PENDING');
    assert.equal(extracted[1].status, 'DEFERRED');
    assert.equal(extracted[1].deferredPhase, 'phase-2');
    assert.deepEqual(extracted[1].impactedPlatforms, ['android']);

    const sb = mkdtempSync(join(tmpdir(), 'studio-v16-1f-'));
    try {
      mkdirSync(join(sb, 'src', 'desktop'), { recursive: true });
      mkdirSync(join(sb, 'tests'), { recursive: true });
      writeFileSync(
        join(sb, 'src', 'desktop', 'clean.mjs'),
        'export function cleanItems(xs) { return [...new Set(xs.map((s) => s.trim()).filter(Boolean))]; }\n',
        'utf8',
      );
      writeFileSync(
        join(sb, 'tests', 'desktop-clean.test.mjs'),
        [
          'import assert from "node:assert/strict";',
          'import test from "node:test";',
          'import { cleanItems } from "../src/desktop/clean.mjs";',
          'test("desktop cleanItems filters blanks", () => {',
          '  assert.deepEqual(cleanItems([" a ", "  ", "b"]), ["a", "b"]);',
          '});',
          '',
        ].join('\n'),
        'utf8',
      );

      const taskId = 'v16-defer-01';
      const intake = generateOnePageContract({
        projectDir: sb,
        taskId,
        plainRequest: '修复命令行 cleanItems 过滤空白项，并且安卓端离线同步功能适配',
      });
      assert.equal(intake.contract.requirements.length, 2);

      const verifyBeforeDefer = freezeAndVerifyCandidate({
        projectDir: sb,
        taskId,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'tests/desktop-clean.test.mjs'],
      });
      assert.equal(verifyBeforeDefer.ok, true);

      const cliDefer = runEngineCli([
        'intake',
        '--defer',
        'REQ-2',
        '--reason',
        '安卓端留到第二阶段真机联调',
        '--phase',
        'phase-2',
        '--contract',
        intake.jsonPath,
      ]);
      assert.equal(cliDefer.status, 0, cliDefer.stdout + cliDefer.stderr);
      assert.equal(cliDefer.json.revision, 2);
      assert.deepEqual(cliDefer.json.deferredReqIds, ['REQ-2']);

      const staleDelivery = evaluateTaskDelivery({ projectDir: sb, taskId });
      assert.equal(staleDelivery.ok, false);
      assert.equal(staleDelivery.code, 'DELIVERY_STALE_VERIFY_PASS_SUPERSEDED_BY_AMENDMENT');

      const verifyAfterDefer = freezeAndVerifyCandidate({
        projectDir: sb,
        taskId,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'tests/desktop-clean.test.mjs'],
      });
      assert.equal(verifyAfterDefer.ok, true, JSON.stringify(verifyAfterDefer));

      const phasedDelivery = evaluateTaskDelivery({ projectDir: sb, taskId });
      assert.equal(phasedDelivery.ok, true, JSON.stringify(phasedDelivery));
      assert.equal(phasedDelivery.code, 'DELIVERY_QUALIFIED');
      assert.equal(phasedDelivery.deferredRequirements.length, 1);
      assert.equal(phasedDelivery.deferredRequirements[0].id, 'REQ-2');
      assert.deepEqual(phasedDelivery.deferredPlatforms, ['android']);
      assert.ok(phasedDelivery.bossBriefLines.some((l) => l.includes('REQ-2') && l.includes('android')));

      deferContractRequirements({
        projectDir: sb,
        taskId,
        reqIds: ['REQ-1'],
        reason: '全部暂缓测试',
        phase: 'phase-2',
      });
      const verifyAllDeferred = freezeAndVerifyCandidate({
        projectDir: sb,
        taskId,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'tests/desktop-clean.test.mjs'],
      });
      assert.equal(verifyAllDeferred.ok, true);
      const allDeferredRes = evaluateTaskDelivery({ projectDir: sb, taskId });
      assert.equal(allDeferredRes.ok, false);
      assert.equal(allDeferredRes.code, 'DELIVERY_ALL_REQUIREMENTS_DEFERRED_REJECTED');
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });
});
