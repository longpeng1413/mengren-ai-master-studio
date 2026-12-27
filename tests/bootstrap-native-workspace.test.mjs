import test from 'node:test';
import assert from 'node:assert/strict';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  bootstrapProject,
  inspectProject,
  parseCargoWorkspaceMembers,
  resolveCurrentStudioBaselineId,
  upgradeProject,
  verifyProjectSetup,
} from '../02-全局自动化配套层/tools/studio-project-bootstrap.mjs';
import { summarizeWorkspace } from '../02-全局自动化配套层/tools/studio-session-start-hook.mjs';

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
    assert.match(skillMd, /反假绿 4\.0/);
    assert.match(skillMd, /MISSING_FULL_ACCEPT_ROBOT/);
    assert.match(skillMd, /STUDIO_MANAGED_SECTION:START/);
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
    assert.equal(verifyRes.outdatedBaseline, false);
    assert.equal(verifyRes.robotReadiness.status, 'READY');
    assert.equal(verifyRes.gateStatus, 'READY');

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

test('漏洞 6 & 7：--upgrade 与重跑 --init 深度无损保留自定义配置、受管块原地刷新且永久跳过私密目录', () => {
  const base = mkdtempSync(join(tmpdir(), 'demo-upgrade-lossless-'));
  const proj = join(base, 'sample-workspace');
  const outsideSecret = join(base, 'external-secrets');
  const symlinkSecret = join(proj, 'scripts', 'linked-secret');
  mkdirSync(proj, { recursive: true });
  mkdirSync(outsideSecret, { recursive: true });
  try {
    makeFile(outsideSecret, 'robot-secret.mjs', 'console.log("MUST_NEVER_SCAN");\n');
    makeFile(proj, 'Cargo.toml', '[package]\nname = "sample-workspace"\nversion = "0.1.0"\n');
    makeFile(proj, 'vault-keys/signing.key', 'TOP_SECRET_MATERIAL');
    makeFile(proj, 'vault-keys/robot-keys.mjs', 'console.log("EXCLUDED_ROBOT");\n');
    makeFile(proj, 'private/signing.pem', 'PRIVATE_PEM');
    makeFile(proj, 'e2e/accept-robot-web.mjs', 'console.log("web robot");\n');
    makeFile(proj, 'qa/robot-desktop.ps1', 'Write-Output "desktop robot"\n');
    makeFile(proj, 'automation/full-accept-android.py', 'print("android robot")\n');
    makeFile(proj, 'tests/unit.test.mjs', 'console.log("unit test");\n');
    makeFile(proj, 'scripts/probe-temp.mjs', 'console.log("temp probe");\n');
    mkdirSync(join(proj, 'scripts'), { recursive: true });
    symlinkSync(outsideSecret, symlinkSecret, process.platform === 'win32' ? 'junction' : 'dir');

    makeFile(
      proj,
      '.agents/skills/verify-sample-workspace/SKILL.md',
      [
        '# Custom Legacy Skill',
        '',
        '## Custom Handwritten Notes',
        'KEEP_THIS_HANDWRITTEN_NOTE_100_PERCENT',
        '',
      ].join('\n'),
    );
    makeFile(
      proj,
      '.agents/rules/studio-governance.md',
      '# Custom Governance\nKEEP_THIS_CUSTOM_GOV_RULE\n',
    );
    makeFile(
      proj,
      '.agents/studio-project.json',
      JSON.stringify(
        {
          schema: 1,
          studioVersion: 'old000000001',
          initializedAt: '2025-01-01T00:00:00.000Z',
          projectName: 'custom-sample-name',
          slug: 'sample-workspace',
          excludedSensitivePaths: ['vault-keys', 'custom-secrets'],
          sensitiveBoundaries: ['CUSTOM_BOUNDARY_NO_EXPORT'],
          releaseBoundaries: ['REQUIRE_SIGNED_RELEASE_TAG'],
          allowedIgnoredTests: [{ test: 'sample::heavy_case', reason: 'needs large corpus' }],
          customMeta: { team: 'core-platform', tier: 'gold' },
          commands: {
            test: ['cargo test'],
            release: ['scripts/custom-release.ps1'],
            customSmoke: ['scripts/custom-smoke.mjs'],
            robot: {
              desktop: ['qa/robot-desktop.ps1'],
            },
          },
          verifySkill: {
            name: 'verify-sample-workspace',
            skillMdRel: '.agents/skills/verify-sample-workspace/SKILL.md',
            featureMapRel: '.agents/skills/verify-sample-workspace/features/README.md',
          },
        },
        null,
        2,
      ) + '\n',
    );

    const beforeVerify = verifyProjectSetup(proj);
    assert.equal(beforeVerify.outdatedBaseline, true);
    assert.ok(beforeVerify.warnings.includes('STUDIO_BASELINE_OUTDATED'));

    const upgraded = upgradeProject(proj);
    assert.equal(upgraded.ok, true);
    assert.equal(upgraded.upgraded, true);

    const expectedBaseline = resolveCurrentStudioBaselineId();
    const p = upgraded.profile;
    assert.equal(p.studioVersion, expectedBaseline);
    assert.equal(p.initializedAt, '2025-01-01T00:00:00.000Z');
    assert.ok(typeof p.upgradedAt === 'string' && p.upgradedAt.length > 0);
    assert.equal(p.projectName, 'custom-sample-name');
    assert.deepEqual(p.excludedSensitivePaths, ['vault-keys', 'custom-secrets']);
    assert.ok(p.sensitiveBoundaries.includes('CUSTOM_BOUNDARY_NO_EXPORT'));
    assert.deepEqual(p.releaseBoundaries, ['REQUIRE_SIGNED_RELEASE_TAG']);
    assert.deepEqual(p.allowedIgnoredTests, [{ test: 'sample::heavy_case', reason: 'needs large corpus' }]);
    assert.deepEqual(p.customMeta, { team: 'core-platform', tier: 'gold' });
    assert.ok(p.commands.release.includes('scripts/custom-release.ps1'));
    assert.deepEqual(p.commands.customSmoke, ['scripts/custom-smoke.mjs']);
    assert.ok(p.commands.robot.desktop.includes('qa/robot-desktop.ps1'));
    assert.ok(p.commands.robot.web.includes('e2e/accept-robot-web.mjs'));
    assert.ok(p.commands.robot.android.includes('automation/full-accept-android.py'));
    assert.ok(!p.commands.fullAccept.some((c) => /unit\.test|probe-temp|robot-keys|robot-secret/i.test(c)));
    assert.ok(!p.moduleMap.includes('vault-keys/'));
    assert.ok(!p.moduleMap.includes('private/'));

    const skillMd = readFileSync(join(proj, '.agents/skills/verify-sample-workspace/SKILL.md'), 'utf8');
    assert.match(skillMd, /KEEP_THIS_HANDWRITTEN_NOTE_100_PERCENT/);
    assert.match(skillMd, /STUDIO_MANAGED_SECTION:START/);
    assert.match(skillMd, /MISSING_FULL_ACCEPT_ROBOT/);
    assert.match(skillMd, /反假绿 4\.0/);

    const govMd = readFileSync(join(proj, '.agents/rules/studio-governance.md'), 'utf8');
    assert.match(govMd, /KEEP_THIS_CUSTOM_GOV_RULE/);
    assert.match(govMd, /STUDIO_MANAGED_SECTION:START/);
    assert.match(govMd, /MISSING_FULL_ACCEPT_ROBOT/);

    const cliUpgrade = spawnSync(process.execPath, [BOOTSTRAP_CLI, '--upgrade', proj], { encoding: 'utf8' });
    assert.equal(cliUpgrade.status, 0, cliUpgrade.stderr);
    const skillMdAfterSecond = readFileSync(join(proj, '.agents/skills/verify-sample-workspace/SKILL.md'), 'utf8');
    assert.equal(skillMdAfterSecond.split('<!-- STUDIO_MANAGED_SECTION:START -->').length - 1, 1);

    const reInit = bootstrapProject(proj);
    assert.equal(reInit.profile.initializedAt, '2025-01-01T00:00:00.000Z');
    assert.deepEqual(reInit.profile.excludedSensitivePaths, ['vault-keys', 'custom-secrets']);
    assert.deepEqual(reInit.profile.customMeta, { team: 'core-platform', tier: 'gold' });
  } finally {
    if (existsSync(symlinkSecret)) {
      try { unlinkSync(symlinkSecret); } catch {}
    }
    rmSync(base, { recursive: true, force: true });
  }
});

test('漏洞 6 & 7：SessionStart 对滞后基线与缺机器人项目同时发出红灯告警且默认只读', () => {
  const base = mkdtempSync(join(tmpdir(), 'demo-session-outdated-'));
  const proj = join(base, 'legacy-desktop-app');
  const stateDir = join(base, 'states');
  mkdirSync(proj, { recursive: true });
  const prevStateDir = process.env.STUDIO_GATE_STATE_DIR;
  process.env.STUDIO_GATE_STATE_DIR = stateDir;
  try {
    makeFile(proj, 'src-tauri/tauri.conf.json', '{"productName":"legacy-desktop-app"}\n');
    makeFile(proj, '.agents/skills/verify-legacy/SKILL.md', '# legacy skill\n');
    makeFile(proj, '.audit/lessons-regression-index.json', '[]\n');
    const profilePath = join(proj, '.agents/studio-project.json');
    makeFile(
      proj,
      '.agents/studio-project.json',
      JSON.stringify(
        {
          schema: 1,
          studioVersion: 'old000000001',
          projectName: 'legacy-desktop-app',
          techStack: ['Tauri'],
          platforms: ['Desktop'],
          commands: { test: ['cargo test'] },
          verifySkill: { name: 'verify-legacy', skillMdRel: '.agents/skills/verify-legacy/SKILL.md' },
        },
        null,
        2,
      ) + '\n',
    );
    const beforeRaw = readFileSync(profilePath, 'utf8');

    const banner = summarizeWorkspace(proj);
    assert.match(banner, /\[Studio Baseline Outdated\]/);
    assert.match(banner, /--upgrade/);
    assert.match(banner, /🚫 缺少全功能检测机器人：打包\/发版\/装机\/投桌面已由门禁护栏拦截/);
    assert.equal(readFileSync(profilePath, 'utf8'), beforeRaw, 'SessionStart must remain read-only by default');

    const vBefore = verifyProjectSetup(proj);
    assert.equal(vBefore.gateStatus, 'ROBOT_REQUIRED_BEFORE_RELEASE');
    assert.equal(vBefore.robotReadiness.status, 'MISSING_ROBOT');
    assert.ok(vBefore.warnings.includes('MISSING_FULL_ACCEPT_ROBOT'));

    makeFile(proj, 'scripts/robot-desktop.mjs', 'console.log("desktop robot");\n');
    upgradeProject(proj);

    const bannerAfter = summarizeWorkspace(proj);
    assert.doesNotMatch(bannerAfter, /\[Studio Baseline Outdated\]/);
    assert.doesNotMatch(bannerAfter, /🚫 缺少全功能检测机器人/);
    assert.match(bannerAfter, /全功能测试机器人\(必跑\): scripts\/robot-desktop\.mjs/);
  } finally {
    if (prevStateDir === undefined) delete process.env.STUDIO_GATE_STATE_DIR;
    else process.env.STUDIO_GATE_STATE_DIR = prevStateDir;
    rmSync(base, { recursive: true, force: true });
  }
});

test('P1-2 渗透回归：损坏 studio-project.json Fail-Closed 拒绝覆写、保留 ios 自定义平台键与多 verify-* 保旧选', () => {
  const base = mkdtempSync(join(tmpdir(), 'demo-p1-2-bootstrap-'));
  const corruptProj = join(base, 'corrupt-proj');
  const multiSkillProj = join(base, 'multi-skill-proj');
  mkdirSync(corruptProj, { recursive: true });
  mkdirSync(multiSkillProj, { recursive: true });
  try {
    makeFile(corruptProj, 'package.json', '{"name":"corrupt-proj"}\n');
    const corruptProfilePath = join(corruptProj, '.agents', 'studio-project.json');
    makeFile(corruptProj, '.agents/studio-project.json', '{ "broken": true, ');
    const origCorrupt = readFileSync(corruptProfilePath, 'utf8');

    assert.throws(() => inspectProject(corruptProj), /CORRUPT_STUDIO_PROJECT_JSON/);
    assert.throws(() => upgradeProject(corruptProj), /CORRUPT_STUDIO_PROJECT_JSON/);
    assert.throws(() => bootstrapProject(corruptProj), /CORRUPT_STUDIO_PROJECT_JSON/);
    assert.equal(readFileSync(corruptProfilePath, 'utf8'), origCorrupt, 'corrupt studio-project.json must not be overwritten');

    makeFile(multiSkillProj, 'package.json', '{"name":"multi-skill-proj"}\n');
    makeFile(multiSkillProj, '.agents/skills/verify-aaa-first/SKILL.md', '# first alphabetically\n');
    makeFile(multiSkillProj, '.agents/skills/verify-zzz-selected/SKILL.md', '# selected legacy skill\nKEEP_SELECTED_SKILL\n');
    makeFile(multiSkillProj, 'scripts/robot-ios.sh', 'echo "ios"\nxcrun simctl list\n');
    makeFile(
      multiSkillProj,
      '.agents/studio-project.json',
      JSON.stringify(
        {
          schema: 1,
          studioVersion: 'old000000001',
          projectName: 'multi-skill-proj',
          commands: {
            robot: { ios: ['bash scripts/robot-ios.sh'] },
            fullAcceptByPlatform: { ios: ['bash scripts/robot-ios.sh'] },
          },
          verifySkill: {
            name: 'verify-zzz-selected',
            skillMdRel: '.agents/skills/verify-zzz-selected/SKILL.md',
            featureMapRel: null,
          },
        },
        null,
        2,
      ) + '\n',
    );

    const up = upgradeProject(multiSkillProj);
    assert.equal(up.ok, true);
    assert.equal(up.profile.verifySkill.name, 'verify-zzz-selected');
    assert.deepEqual(up.profile.commands.robot.ios, ['bash scripts/robot-ios.sh']);
    assert.deepEqual(up.profile.commands.fullAcceptByPlatform.ios, ['bash scripts/robot-ios.sh']);
    assert.ok(up.profile.commands.fullAccept.includes('bash scripts/robot-ios.sh'));
    const selectedSkillMd = readFileSync(join(multiSkillProj, '.agents/skills/verify-zzz-selected/SKILL.md'), 'utf8');
    assert.match(selectedSkillMd, /KEEP_SELECTED_SKILL/);
    assert.match(selectedSkillMd, /STUDIO_MANAGED_SECTION:START/);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});
