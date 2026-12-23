import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  bootstrapProject,
  inspectProject,
  parseCargoWorkspaceMembers,
  verifyProjectSetup,
} from '../02-全局自动化配套层/tools/studio-project-bootstrap.mjs';

const BOOTSTRAP_CLI = resolve('02-全局自动化配套层/tools/studio-project-bootstrap.mjs');

function makeFile(root, relPath, content = '') {
  const full = join(root, ...relPath.split('/'));
  mkdirSync(join(full, '..'), { recursive: true });
  writeFileSync(full, content, 'utf8');
}

function createDemoRustWorkspace() {
  const base = mkdtempSync(join(tmpdir(), 'demo-rust-ws-'));
  const proj = join(base, 'demo-rust-workspace');
  mkdirSync(proj, { recursive: true });

  makeFile(
    proj,
    'Cargo.toml',
    [
      '[workspace]',
      'resolver = "2" # workspace resolver',
      'members = [',
      '  "crates/*", # core crates',
      '  "apps/windows/*",',
      '  # "crates/disabled-commented",',
      ']',
      'exclude = [',
      '  "crates/experimental", # skip prototype',
      '  "apps/android/*",',
      ']',
      '',
      '[workspace.dependencies]',
      'serde = "1.0"',
      '',
    ].join('\n'),
  );

  makeFile(proj, 'crates/core-engine/Cargo.toml', '[package]\nname = "core-engine"\nversion = "0.1.0"\n');
  makeFile(proj, 'crates/protocol-sdk/Cargo.toml', '[package]\nname = "protocol-sdk"\nversion = "0.1.0"\n');
  makeFile(proj, 'crates/experimental/Cargo.toml', '[package]\nname = "experimental"\nversion = "0.1.0"\n');
  makeFile(proj, 'crates/README.md', '# crates\n');
  makeFile(proj, 'apps/windows/server/Cargo.toml', '[package]\nname = "demo-server"\nversion = "0.1.0"\n');
  makeFile(proj, 'apps/android/app/build.gradle.kts', 'plugins { id("com.android.application") }\n');
  makeFile(proj, 'apps/android/.gradle/8.14/cache.bin', 'binary-cache');
  makeFile(proj, '.gradle/wrapper.bin', 'cache');
  makeFile(proj, '.kotlin/daemon.bin', 'cache');
  makeFile(proj, '.cxx/build.ninja', 'ninja');
  makeFile(proj, '.turbo/state.json', '{}');

  makeFile(proj, 'scripts/robot-desktop.ps1', 'Write-Output "desktop robot"\n');
  makeFile(proj, 'scripts/robot-android.mjs', 'console.log("android robot");\n');
  makeFile(proj, 'scripts/verify-accept.mjs', 'console.log("full accept");\n');
  makeFile(proj, 'scripts/verify-server.py', 'print("server verify")\n');
  makeFile(proj, 'scripts/verify-install.mjs', 'console.log("install check");\n');

  return { base, proj };
}

test('parseCargoWorkspaceMembers and inspectProject handle multi-platform Rust Workspace and ignore caches', () => {
  const { base, proj } = createDemoRustWorkspace();
  try {
    const members = parseCargoWorkspaceMembers(proj);
    assert.deepEqual(members, [
      'apps/windows/server',
      'crates/core-engine',
      'crates/protocol-sdk',
    ]);

    const info = inspectProject(proj);
    assert.deepEqual(info.workspaceMembers, [
      'apps/windows/server',
      'crates/core-engine',
      'crates/protocol-sdk',
    ]);
    assert.ok(info.platforms.includes('Windows'));
    assert.ok(info.platforms.includes('Android'));
    assert.ok(info.techStack.includes('Rust (Cargo Workspace)'));
    assert.ok(info.techStack.includes('Android'));

    assert.equal(info.commands.test[0], 'cargo test --workspace');
    assert.ok(info.commands.verify.includes('cargo fmt --all -- --check'));
    assert.ok(info.commands.verify.includes('cargo clippy --workspace --all-targets -- -D warnings'));

    assert.deepEqual(info.commands.robot, {
      all: ['scripts/verify-accept.mjs'],
      desktop: ['scripts/robot-desktop.ps1'],
      android: ['scripts/robot-android.mjs'],
      web: [],
      server: ['scripts/verify-server.py'],
    });
    assert.deepEqual(info.commands.fullAcceptByPlatform, {
      desktop: ['scripts/robot-desktop.ps1'],
      android: ['scripts/robot-android.mjs'],
      web: [],
      server: ['scripts/verify-server.py'],
    });
    assert.ok(info.commands.fullAccept.includes('scripts/robot-desktop.ps1'));
    assert.ok(info.commands.fullAccept.includes('scripts/robot-android.mjs'));
    assert.ok(info.commands.fullAccept.includes('scripts/verify-accept.mjs'));
    assert.ok(info.commands.fullAccept.includes('scripts/verify-server.py'));
    assert.ok(!info.commands.fullAccept.includes('scripts/verify-install.mjs'));

    for (const ignored of ['.gradle/', '.kotlin/', '.cxx/', '.turbo/']) {
      assert.ok(!info.moduleMap.includes(ignored), `ignored dir should not appear in moduleMap: ${ignored}`);
    }
    assert.ok(info.entrypoints.includes('apps/android/app/build.gradle.kts'));
    const serialized = JSON.stringify(info);
    assert.ok(!/(?:^|["\\/])\.gradle(?:["\\/]|$)/.test(serialized), 'cache dir .gradle must not leak into inspect output');
    assert.ok(!serialized.includes('8.14'), 'gradle cache version dir must not leak into inspect output');
    assert.ok(!serialized.includes('cache.bin'), 'cache file must not leak into inspect output');

    makeFile(proj, 'Cargo.toml', '[workspace]\nmembers = ["crates/*", "apps/android/*"]\n');
    const expandedWithAndroid = parseCargoWorkspaceMembers(proj);
    assert.ok(expandedWithAndroid.includes('apps/android/app'));
    assert.ok(!expandedWithAndroid.some((m) => m.includes('.gradle')));
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test('bootstrapProject writes workspaceMembers, allowedIgnoredTests, commands.robot and upgraded SKILL.md', () => {
  const { base, proj } = createDemoRustWorkspace();
  try {
    const res = bootstrapProject(proj);
    assert.equal(res.ok, true);

    const profilePath = join(proj, '.agents', 'studio-project.json');
    assert.ok(existsSync(profilePath));
    const profile = JSON.parse(readFileSync(profilePath, 'utf8'));
    assert.deepEqual(profile.workspaceMembers, [
      'apps/windows/server',
      'crates/core-engine',
      'crates/protocol-sdk',
    ]);
    assert.deepEqual(profile.allowedIgnoredTests, []);
    assert.deepEqual(profile.commands.robot, {
      all: ['scripts/verify-accept.mjs'],
      desktop: ['scripts/robot-desktop.ps1'],
      android: ['scripts/robot-android.mjs'],
      web: [],
      server: ['scripts/verify-server.py'],
    });

    const skillPath = join(proj, profile.verifySkill.skillMdRel);
    assert.ok(existsSync(skillPath));
    const skillMd = readFileSync(skillPath, 'utf8');
    assert.match(skillMd, /## 1\. Doctor/);
    assert.match(skillMd, /## 2\. Drive/);
    assert.match(skillMd, /## 3\. Evidence & Regression/);
    assert.match(skillMd, /## 4\. 数据安全与敏感边界/);
    assert.match(skillMd, /## 5\. 功能地图索引/);
    assert.match(skillMd, /全功能检测机器人三层架构与标准 JSON 证据契约/);
    assert.match(skillMd, /L1 核心单测 \+ CLI 真跑/);
    assert.match(skillMd, /L2 桌面进程与 UI 探针/);
    assert.match(skillMd, /L3 Android adb 帧率与零崩溃探针/);
    assert.match(skillMd, /反假绿 2\.0 铁律/);
    assert.match(skillMd, /allow\*Mask/);
    assert.match(skillMd, /count > 0/);
    assert.match(skillMd, /studio-engine\.mjs audit-qa-report/);

    profile.allowedIgnoredTests = [{ test: 'core_engine::slow_replay', reason: 'heavy fixture' }];
    writeFileSync(profilePath, JSON.stringify(profile, null, 2) + '\n', 'utf8');
    const rerun = bootstrapProject(proj);
    assert.deepEqual(rerun.profile.allowedIgnoredTests, [
      { test: 'core_engine::slow_replay', reason: 'heavy fixture' },
    ]);

    const verifyRes = verifyProjectSetup(proj);
    assert.equal(verifyRes.ok, true);
    assert.deepEqual(verifyRes.issues, []);

    const cliCheck = spawnSync(process.execPath, [BOOTSTRAP_CLI, '--check', proj], { encoding: 'utf8' });
    assert.equal(cliCheck.status, 0, cliCheck.stderr);
    const parsedCheck = JSON.parse(cliCheck.stdout);
    assert.deepEqual(parsedCheck.workspaceMembers, profile.workspaceMembers);

    const cliVerify = spawnSync(process.execPath, [BOOTSTRAP_CLI, '--verify', proj], { encoding: 'utf8' });
    assert.equal(cliVerify.status, 0, cliVerify.stderr);
    const parsedVerify = JSON.parse(cliVerify.stdout);
    assert.equal(parsedVerify.ok, true);
    assert.deepEqual(parsedVerify.issues, []);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test('single-crate Rust project preserves backward-compatible defaults', () => {
  const base = mkdtempSync(join(tmpdir(), 'demo-rust-single-'));
  const proj = join(base, 'demo-single-crate');
  mkdirSync(proj, { recursive: true });
  try {
    makeFile(proj, 'Cargo.toml', '[package]\nname = "demo-single"\nversion = "0.1.0"\n');
    const info = inspectProject(proj);
    assert.deepEqual(info.workspaceMembers, []);
    assert.ok(info.techStack.includes('Rust (Cargo)'));
    assert.ok(!info.techStack.includes('Rust (Cargo Workspace)'));
    assert.ok(info.commands.test.includes('cargo test'));
    assert.ok(info.commands.verify.includes('cargo clippy --all-targets -- -D warnings'));
    assert.deepEqual(info.commands.robot, { all: [], desktop: [], android: [], web: [], server: [] });
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});
