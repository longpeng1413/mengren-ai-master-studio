import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmdirSync, rmSync, statSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { auditAndUpgradeProjects, discoverManagedProjects, isForbiddenOrSymlinkPath } from '../scripts/audit-projects.mjs';
import { runBatchBootstrap } from '../scripts/bootstrap-batch.mjs';
import { runFullAcceptRobot } from '../scripts/full-accept-robot.mjs';

const THIS_DIR = resolve(fileURLToPath(import.meta.url), '..');
const KIT_ROOT = resolve(THIS_DIR, '..');
const AUDIT_SCRIPT = join(KIT_ROOT, 'scripts', 'audit-projects.mjs');
const INSTALL_SCRIPT = join(KIT_ROOT, 'scripts', 'install.mjs');
const UPDATE_SCRIPT = join(KIT_ROOT, 'scripts', 'update.mjs');
const BATCH_SCRIPT = join(KIT_ROOT, 'scripts', 'bootstrap-batch.mjs');

function runNode(scriptPath, args = []) {
  const cleanEnv = { ...process.env };
  delete cleanEnv.NODE_TEST_CONTEXT;
  return spawnSync(process.execPath, [scriptPath, ...args], {
    cwd: KIT_ROOT,
    env: cleanEnv,
    encoding: 'utf8',
    timeout: 60000,
  });
}

test('1. 智能嵌套源码仓发现：拦截祖先私密根、excludedSensitivePaths 子包、弱 manifest 容器、纯文档仓与符号链接', async () => {
  const sb = mkdtempSync(join(tmpdir(), 'studio-audit-discover-'));
  const linkedProj = join(sb, 'linked-app');
  const linkedVault = join(sb, 'linked-vault-pkg');
  const realTarget = join(sb, 'private', 'hidden-app');
  try {
    const wrapper = join(sb, 'export-snapshot');
    const nestedSrc = join(wrapper, 'inner-rust-app');
    mkdirSync(nestedSrc, { recursive: true });
    writeFileSync(join(wrapper, 'manifest.json'), '{"name":"export-snapshot"}\n', 'utf8');
    writeFileSync(join(nestedSrc, 'Cargo.toml'), '[package]\nname = "inner"\nversion = "0.1.0"\n', 'utf8');

    const scopedContainer = join(sb, 'scoped-workspace');
    const excludedPkg = join(scopedContainer, 'vault-zone', 'secret-pkg');
    const normalPkg = join(scopedContainer, 'public-pkg');
    mkdirSync(join(scopedContainer, '.agents'), { recursive: true });
    mkdirSync(excludedPkg, { recursive: true });
    mkdirSync(normalPkg, { recursive: true });
    writeFileSync(join(scopedContainer, 'manifest.json'), '{"name":"scoped-workspace"}\n', 'utf8');
    writeFileSync(
      join(scopedContainer, '.agents', 'studio-project.json'),
      JSON.stringify({ studioVersion: 'old000000000', excludedSensitivePaths: ['vault-zone'] }, null, 2) + '\n',
      'utf8',
    );
    writeFileSync(join(excludedPkg, 'package.json'), '{"name":"secret-pkg"}\n', 'utf8');
    writeFileSync(join(normalPkg, 'package.json'), '{"name":"public-pkg"}\n', 'utf8');

    const pureExport = join(sb, 'manifest-only-bundle');
    mkdirSync(pureExport, { recursive: true });
    writeFileSync(join(pureExport, 'manifest.json'), '{"name":"bundle"}\n', 'utf8');
    writeFileSync(join(pureExport, 'README.md'), '# Exported snapshot\n', 'utf8');

    const docsOnly = join(sb, 'docs-notes-repo');
    mkdirSync(join(docsOnly, '.git'), { recursive: true });
    writeFileSync(join(docsOnly, 'README.md'), '# Personal docs\n', 'utf8');
    writeFileSync(join(docsOnly, 'guide.txt'), 'plain text\n', 'utf8');

    const docsWithProfile = join(sb, 'docs-initialized-repo');
    mkdirSync(join(docsWithProfile, '.git'), { recursive: true });
    mkdirSync(join(docsWithProfile, '.agents'), { recursive: true });
    writeFileSync(join(docsWithProfile, 'README.md'), '# Managed docs\n', 'utf8');
    writeFileSync(join(docsWithProfile, '.agents', 'studio-project.json'), '{"studioVersion":"old000000000"}\n', 'utf8');

    const gitScriptRepo = join(sb, 'git-script-repo');
    mkdirSync(join(gitScriptRepo, '.git'), { recursive: true });
    mkdirSync(join(gitScriptRepo, 'scripts'), { recursive: true });
    writeFileSync(join(gitScriptRepo, 'scripts', 'deploy.ps1'), 'Write-Output "ok"\n', 'utf8');

    const backupNestedPkg = join(sb, '备份', 'old-app');
    const archiveNestedPkg = join(sb, 'archive', 'archived-app');
    mkdirSync(backupNestedPkg, { recursive: true });
    mkdirSync(archiveNestedPkg, { recursive: true });
    writeFileSync(join(backupNestedPkg, 'package.json'), '{"name":"old-backup-app"}\n', 'utf8');
    writeFileSync(join(archiveNestedPkg, 'package.json'), '{"name":"archived-app"}\n', 'utf8');

    mkdirSync(realTarget, { recursive: true });
    writeFileSync(join(realTarget, 'package.json'), '{"name":"hidden-secret"}\n', 'utf8');
    symlinkSync(realTarget, linkedProj, process.platform === 'win32' ? 'junction' : 'dir');
    symlinkSync(excludedPkg, linkedVault, process.platform === 'win32' ? 'junction' : 'dir');

    const found = discoverManagedProjects([sb], { maxDepth: 3 });
    const byDir = new Map(found.map((item) => [resolve(item.projectDir), item]));

    assert.equal(byDir.get(resolve(wrapper))?.classification, 'container_or_export_wrapper');
    assert.equal(byDir.get(resolve(nestedSrc))?.classification, 'active_code_project');
    assert.equal(byDir.get(resolve(scopedContainer))?.classification, 'container_or_export_wrapper');
    assert.equal(byDir.get(resolve(normalPkg))?.classification, 'active_code_project');
    assert.equal(byDir.has(resolve(excludedPkg)), false);
    assert.equal(byDir.get(resolve(pureExport))?.classification, 'container_or_export_wrapper');
    assert.equal(byDir.get(resolve(docsOnly))?.classification, 'docs_only_repo');
    assert.equal(byDir.get(resolve(docsWithProfile))?.classification, 'active_code_project');
    assert.equal(byDir.get(resolve(gitScriptRepo))?.classification, 'active_code_project');
    assert.equal(byDir.has(resolve(realTarget)), false);
    assert.equal(byDir.has(resolve(linkedProj)), false);
    assert.equal(byDir.has(resolve(linkedVault)), false);
    assert.equal(byDir.has(resolve(backupNestedPkg)), false);
    assert.equal(byDir.has(resolve(archiveNestedPkg)), false);

    assert.equal(isForbiddenOrSymlinkPath(join(sb, 'private')), true);
    assert.equal(isForbiddenOrSymlinkPath(realTarget), true);
    assert.equal(isForbiddenOrSymlinkPath(linkedProj), true);
    assert.deepEqual(discoverManagedProjects([join(sb, 'private')], { maxDepth: 3 }), []);
    assert.deepEqual(discoverManagedProjects([realTarget], { maxDepth: 3 }), []);
    assert.deepEqual(discoverManagedProjects([linkedProj], { maxDepth: 3 }), []);

    const directPrivAudit = await auditAndUpgradeProjects({ scanRoots: [join(sb, 'private')], upgrade: true });
    assert.equal(directPrivAudit.summary.activeCodeProjects, 0);
    assert.equal(directPrivAudit.summary.forbiddenRootsSkipped, 1);
    assert.equal(existsSync(join(realTarget, '.agents')), false);

    const scopedUpgrade = await auditAndUpgradeProjects({ scanRoots: [scopedContainer], upgrade: true, maxDepth: 3 });
    assert.equal(scopedUpgrade.ok, true);
    assert.equal(existsSync(join(normalPkg, '.agents', 'studio-project.json')), true);
    assert.equal(existsSync(join(excludedPkg, '.agents')), false);
  } finally {
    for (const lnk of [linkedProj, linkedVault]) {
      if (existsSync(lnk)) {
        try { unlinkSync(lnk); } catch { rmdirSync(lnk); }
      }
    }
    rmSync(sb, { recursive: true, force: true });
  }
});

test('2. 只读体检准确检出滞后基线、缺机器人发版锁死、已就绪机器人与多类可疑历史回执（100% 不写盘）', async () => {
  const sb = mkdtempSync(join(tmpdir(), 'studio-audit-readonly-'));
  try {
    const outdatedNoRobot = join(sb, 'outdated-app');
    mkdirSync(join(outdatedNoRobot, '.agents'), { recursive: true });
    mkdirSync(join(outdatedNoRobot, '.audit'), { recursive: true });
    writeFileSync(join(outdatedNoRobot, 'package.json'), '{"name":"outdated-app","scripts":{"test":"node --test"}}\n', 'utf8');
    const origProfileText =
      JSON.stringify(
        {
          schema: 1,
          studioVersion: 'outdated1234',
          projectName: 'outdated-app',
          sensitiveBoundaries: ['边界A'],
          releaseBoundaries: ['发版边界B'],
          excludedSensitivePaths: ['vault'],
          allowedIgnoredTests: ['slow_case'],
        },
        null,
        2,
      ) + '\n';
    writeFileSync(join(outdatedNoRobot, '.agents', 'studio-project.json'), origProfileText, 'utf8');

    const receiptDesktop = join(outdatedNoRobot, '.audit', 'runtime-verify-desktop.json');
    const origReceiptText = JSON.stringify({ schema: 2, ok: true, command: 'cargo test --skip slow' }, null, 2) + '\n';
    writeFileSync(receiptDesktop, origReceiptText, 'utf8');

    const receiptFullMissingScope = join(outdatedNoRobot, '.audit', 'runtime-verify-full-accept-android.json');
    writeFileSync(
      receiptFullMissingScope,
      JSON.stringify(
        {
          schema: 4,
          ok: true,
          platform: 'full-accept-android',
          coveredPlatforms: ['android'],
          command: 'node scripts/e2e-robot-android.mjs',
          qaAudit: { ok: true, violationCount: 2 },
          androidRuntimeEvidenceOk: false,
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );

    const readyApp = join(sb, 'ready-app');
    mkdirSync(join(readyApp, 'scripts'), { recursive: true });
    writeFileSync(join(readyApp, 'scripts', 'e2e-robot.mjs'), 'console.log("ok");\n', 'utf8');
    writeFileSync(
      join(readyApp, 'package.json'),
      JSON.stringify({ name: 'ready-app', scripts: { 'verify:accept': 'node scripts/e2e-robot.mjs' } }, null, 2) + '\n',
      'utf8',
    );

    const res = await auditAndUpgradeProjects({ scanRoots: [sb], upgrade: false, maxDepth: 2 });
    assert.equal(res.ok, true);
    assert.equal(res.mode, 'audit');
    assert.equal(res.summary.activeCodeProjects, 2);
    assert.equal(res.summary.outdatedBaselineCount, 2);
    assert.equal(res.summary.robotReadyCount, 1);
    assert.equal(res.summary.robotMissingReleaseBlockedCount, 1);
    assert.equal(res.summary.suspiciousReceiptsTotal, 2);

    const pOut = res.projects.find((p) => resolve(p.projectDir) === resolve(outdatedNoRobot));
    assert.equal(pOut.initialized, true);
    assert.equal(pOut.studioVersion, 'outdated1234');
    assert.equal(pOut.outdatedBaseline, true);
    assert.equal(pOut.robotReadiness.status, 'MISSING_ROBOT');
    assert.equal(pOut.robotReadiness.releaseBlocked, true);
    assert.deepEqual(pOut.preservedCustomFields, {
      sensitiveBoundaries: 1,
      releaseBoundaries: 1,
      excludedSensitivePaths: 1,
      allowedIgnoredTests: 1,
    });
    assert.equal(pOut.suspiciousReceipts.length, 2);
    const desktopFinding = pOut.suspiciousReceipts.find((r) => r.file.endsWith('runtime-verify-desktop.json'));
    assert.ok(desktopFinding.violations.includes('LEGACY_RECEIPT_SCHEMA'));
    assert.ok(desktopFinding.violations.includes('CLI_SKIP_FILTER_REJECTED'));

    const androidFinding = pOut.suspiciousReceipts.find((r) => r.file.endsWith('runtime-verify-full-accept-android.json'));
    assert.ok(androidFinding.violations.includes('MISSING_FULL_ACCEPT_SCOPE'));
    assert.ok(androidFinding.violations.includes('UNAUDITED_FULL_ACCEPT_RECEIPT'));
    assert.ok(androidFinding.violations.includes('MISSING_ANDROID_RUNTIME_EVIDENCE'));

    const pReady = res.projects.find((p) => resolve(p.projectDir) === resolve(readyApp));
    assert.equal(pReady.initialized, false);
    assert.equal(pReady.robotReadiness.status, 'READY');
    assert.equal(pReady.robotReadiness.releaseBlocked, false);
    assert.ok(pReady.robotReadiness.validEntries.length >= 1);

    assert.equal(readFileSync(join(outdatedNoRobot, '.agents', 'studio-project.json'), 'utf8'), origProfileText);
    assert.equal(readFileSync(receiptDesktop, 'utf8'), origReceiptText);
    assert.equal(existsSync(join(readyApp, '.agents')), false);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('3. --upgrade 深度无损升级：允许重复边界合法去重并 100% 保留唯一项、私密禁区零触碰、不误伤文档与快照外壳', () => {
  const sb = mkdtempSync(join(tmpdir(), 'studio-audit-upgrade-'));
  try {
    const appDir = join(sb, 'custom-app');
    mkdirSync(join(appDir, '.agents'), { recursive: true });
    mkdirSync(join(appDir, 'private'), { recursive: true });
    mkdirSync(join(appDir, 'custom-vault'), { recursive: true });
    writeFileSync(join(appDir, 'package.json'), '{"name":"custom-app","version":"1.0.0"}\n', 'utf8');

    const origProfile = {
      schema: 1,
      studioVersion: 'old-baseline-001',
      projectName: 'Custom App Display',
      slug: 'custom-app',
      rootDir: appDir,
      sensitiveBoundaries: ['严禁接触正式生产凭证', '严禁接触正式生产凭证', '严禁导出本地隐私目录'],
      releaseBoundaries: ['正式发版前须通过桌面端与接口回归'],
      excludedSensitivePaths: ['custom-vault'],
      allowedIgnoredTests: [{ name: 'heavy_matrix', reason: 'manual_soak_only' }, 'slow_network_test'],
    };
    writeFileSync(join(appDir, '.agents', 'studio-project.json'), JSON.stringify(origProfile, null, 2) + '\n', 'utf8');

    const privFile = join(appDir, 'private', 'cert.pem');
    const vaultFile = join(appDir, 'custom-vault', 'secret.key');
    writeFileSync(privFile, 'CERT_DATA_UNCHANGED\n', 'utf8');
    writeFileSync(vaultFile, 'VAULT_KEY_UNCHANGED\n', 'utf8');
    const privMtime = statSync(privFile).mtimeMs;
    const vaultMtime = statSync(vaultFile).mtimeMs;

    const wrapper = join(sb, 'snapshot-container');
    const innerApp = join(wrapper, 'nested-node-app');
    mkdirSync(innerApp, { recursive: true });
    writeFileSync(join(wrapper, 'manifest.json'), '{"name":"snapshot"}\n', 'utf8');
    writeFileSync(join(innerApp, 'package.json'), '{"name":"nested-node-app"}\n', 'utf8');

    const docsRepo = join(sb, 'pure-docs');
    mkdirSync(join(docsRepo, '.git'), { recursive: true });
    writeFileSync(join(docsRepo, 'NOTES.md'), '# Notes\n', 'utf8');

    const dryRun = runNode(AUDIT_SCRIPT, ['--upgrade', '--dry-run', '--json', sb]);
    assert.equal(dryRun.status, 0, dryRun.stderr);
    const dryJson = JSON.parse(dryRun.stdout);
    assert.equal(dryJson.mode, 'upgrade-dry-run');
    assert.equal(existsSync(join(innerApp, '.agents')), false);

    const upRun = runNode(AUDIT_SCRIPT, ['--upgrade', '--json', sb]);
    assert.equal(upRun.status, 0, `${upRun.stdout}\n${upRun.stderr}`);
    const upJson = JSON.parse(upRun.stdout);
    assert.equal(upJson.ok, true);
    assert.equal(upJson.mode, 'upgrade');
    assert.equal(upJson.summary.upgradedCount, 2);
    assert.equal(upJson.summary.upgradeFailedCount, 0);

    const pCustom = upJson.projects.find((p) => resolve(p.projectDir) === resolve(appDir));
    assert.equal(pCustom.upgraded, true);
    assert.equal(pCustom.outdatedBaseline, false);
    assert.equal(pCustom.studioVersion, upJson.currentBaseline);
    assert.equal(pCustom.upgradeResult.ok, true);
    assert.equal(pCustom.upgradeResult.preservationVerified, true);

    const afterProfile = JSON.parse(readFileSync(join(appDir, '.agents', 'studio-project.json'), 'utf8'));
    assert.equal(afterProfile.studioVersion, upJson.currentBaseline);
    assert.ok(afterProfile.sensitiveBoundaries.includes('严禁接触正式生产凭证'));
    assert.ok(afterProfile.sensitiveBoundaries.includes('严禁导出本地隐私目录'));
    assert.deepEqual(afterProfile.releaseBoundaries, origProfile.releaseBoundaries);
    assert.ok(afterProfile.excludedSensitivePaths.includes('custom-vault'));
    assert.deepEqual(afterProfile.allowedIgnoredTests, origProfile.allowedIgnoredTests);

    assert.equal(readFileSync(privFile, 'utf8'), 'CERT_DATA_UNCHANGED\n');
    assert.equal(statSync(privFile).mtimeMs, privMtime);
    assert.equal(readFileSync(vaultFile, 'utf8'), 'VAULT_KEY_UNCHANGED\n');
    assert.equal(statSync(vaultFile).mtimeMs, vaultMtime);

    assert.equal(existsSync(join(innerApp, '.agents', 'studio-project.json')), true);
    assert.equal(existsSync(join(wrapper, '.agents')), false);
    assert.equal(existsSync(join(docsRepo, '.agents')), false);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('4. CLI 参数校验及 bootstrap-batch dry-run 保留已有机器人登记 / install & update 联动', async () => {
  const sb = mkdtempSync(join(tmpdir(), 'studio-audit-cli-'));
  try {
    const badDepthLow = runNode(AUDIT_SCRIPT, ['--depth', '0', sb]);
    assert.equal(badDepthLow.status, 2);
    const badDepthHigh = runNode(AUDIT_SCRIPT, ['--depth', '4', sb]);
    assert.equal(badDepthHigh.status, 2);
    const badFlag = runNode(AUDIT_SCRIPT, ['--unknown-flag', sb]);
    assert.equal(badFlag.status, 2);
    const noArgs = runNode(AUDIT_SCRIPT, []);
    assert.equal(noArgs.status, 2);

    const wrapper = join(sb, 'wrap');
    const nested = join(wrapper, 'real-app');
    mkdirSync(join(nested, '.agents'), { recursive: true });
    mkdirSync(join(nested, 'tools'), { recursive: true });
    writeFileSync(join(wrapper, 'manifest.json'), '{"name":"wrap"}\n', 'utf8');
    writeFileSync(join(nested, 'package.json'), '{"name":"real-app"}\n', 'utf8');
    writeFileSync(join(nested, 'tools', 'custom-check.mjs'), 'console.log("ok");\n', 'utf8');
    writeFileSync(
      join(nested, '.agents', 'studio-project.json'),
      JSON.stringify(
        {
          schema: 1,
          studioVersion: 'old000000000',
          projectName: 'Real App',
          commands: { robot: { all: ['node tools/custom-check.mjs'] }, fullAccept: ['node tools/custom-check.mjs'] },
          excludedSensitivePaths: ['secret-zone'],
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );

    const batchDry = await runBatchBootstrap({ scanRoots: [sb], dryRun: true });
    assert.equal(batchDry.ok, true);
    assert.equal(batchDry.discoveredCount, 1);
    assert.equal(batchDry.results[0].robotReadiness.status, 'READY');
    assert.equal(batchDry.results[0].robotReadiness.releaseBlocked, false);

    const batchRes = await runBatchBootstrap({ scanRoots: [sb], dryRun: false });
    assert.equal(batchRes.ok, true);
    assert.equal(batchRes.discoveredCount, 1);
    assert.equal(resolve(batchRes.results[0].projectDir), resolve(nested));
    assert.equal(batchRes.results[0].robotReadiness.status, 'READY');
    assert.equal(existsSync(join(wrapper, '.agents')), false);

    const batchCli = runNode(BATCH_SCRIPT, ['--dry-run', sb]);
    assert.equal(batchCli.status, 0, batchCli.stderr);
    const batchJson = JSON.parse(batchCli.stdout);
    assert.equal(batchJson.discoveredCount, 1);
    assert.equal(batchJson.results[0].robotReadiness.status, 'READY');

    const missingUpgradeValInst = runNode(INSTALL_SCRIPT, ['--upgrade-projects']);
    assert.equal(missingUpgradeValInst.status, 2);
    assert.ok(missingUpgradeValInst.stderr.includes('MISSING_CLI_FLAG_VALUE'));

    const missingUpgradeValUpd = runNode(UPDATE_SCRIPT, ['--upgrade-projects']);
    assert.equal(missingUpgradeValUpd.status, 2);
    assert.ok(missingUpgradeValUpd.stderr.includes('MISSING_CLI_FLAG_VALUE'));
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('5. schema: 4 回执签发与 PreToolUse 放行/kill作废闭环 + full-accept-robot 真实产出报告过 audit-qa-report 0 违规', () => {
  const sb = mkdtempSync(join(tmpdir(), 'studio-robot-schema4-'));
  try {
    const gateScript = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-delivery-gate-hook.mjs');
    const pluginDirEntry = readdirSync(KIT_ROOT, { withFileTypes: true })
      .filter((e) => e.isDirectory() && /^01-核心毕业插件(?:-[0-9a-f]{12})?$/i.test(e.name))
      .map((e) => e.name)
      .sort()
      .reverse()[0];
    assert.ok(pluginDirEntry, 'missing 01-核心毕业插件-* directory');
    const engineScript = join(KIT_ROOT, pluginDirEntry, 'mengren-master-studio', 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs');
    const gateEnv = {
      ...process.env,
      STUDIO_HOOK_DISABLE_LOG: '1',
      STUDIO_GATE_STATE_DIR: join(sb, 'gate-states'),
    };
    const callGate = (event, payload) => {
      const r = spawnSync(process.execPath, [gateScript, '--event', event], {
        cwd: KIT_ROOT,
        input: JSON.stringify(payload),
        encoding: 'utf8',
        env: gateEnv,
        timeout: 15000,
      });
      return { status: r.status, out: JSON.parse((r.stdout || '{}').trim() || '{}') };
    };

    const proj = join(sb, 'tauri-demo');
    mkdirSync(join(proj, 'src-tauri'), { recursive: true });
    mkdirSync(join(proj, 'scripts'), { recursive: true });
    writeFileSync(join(proj, 'src-tauri', 'tauri.conf.json'), '{"productName":"demo"}\n', 'utf8');
    writeFileSync(
      join(proj, 'package.json'),
      JSON.stringify(
        {
          name: 'tauri-demo',
          scripts: {
            'verify:accept': 'node scripts/e2e-robot.mjs',
            'verify:accept:desktop': 'node scripts/e2e-robot.mjs',
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(proj, 'scripts', 'e2e-robot.mjs'),
      [
        "import { createHash } from 'node:crypto';",
        "import { mkdirSync, writeFileSync } from 'node:fs';",
        "import { join, resolve } from 'node:path';",
        "import { deflateSync } from 'node:zlib';",
        'function makeCrc32(buf) {',
        '  let crc = 0xffffffff;',
        '  for (let i = 0; i < buf.length; i++) {',
        '    crc ^= buf[i];',
        '    for (let j = 0; j < 8; j++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);',
        '  }',
        '  return (crc ^ 0xffffffff) >>> 0;',
        '}',
        'function pngChunk(type, data) {',
        '  const t = Buffer.from(type, "ascii");',
        '  const len = Buffer.alloc(4); len.writeUInt32BE(data.length, 0);',
        '  const body = Buffer.concat([t, data]);',
        '  const crc = Buffer.alloc(4); crc.writeUInt32BE(makeCrc32(body), 0);',
        '  return Buffer.concat([len, body, crc]);',
        '}',
        'function buildRichPng(w, h) {',
        '  const ihdr = Buffer.alloc(13);',
        '  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 2;',
        '  const raw = Buffer.alloc((w * 3 + 1) * h);',
        '  for (let y = 0; y < h; y++) {',
        '    const row = y * (w * 3 + 1); raw[row] = 0;',
        '    for (let x = 0; x < w; x++) {',
        '      const p = row + 1 + x * 3;',
        '      raw[p] = ((x * 5 + y * 3) ^ (x >> 2)) & 255;',
        '      raw[p + 1] = ((x * 7 + y * 11) ^ (y >> 1)) & 255;',
        '      raw[p + 2] = ((x * 13 + y * 17) ^ ((x + y) >> 2)) & 255;',
        '    }',
        '  }',
        '  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);',
        '  return Buffer.concat([sig, pngChunk("IHDR", ihdr), pngChunk("IDAT", deflateSync(raw)), pngChunk("IEND", Buffer.alloc(0))]);',
        '}',
        "const auditDir = resolve(join(process.cwd(), '.audit'));",
        'mkdirSync(auditDir, { recursive: true });',
        "const shotRel = '.audit/e2e-desktop-pass.png';",
        'const shotBuf = buildRichPng(320, 240);',
        'writeFileSync(resolve(process.cwd(), shotRel), shotBuf);',
        'const shotSha = createHash("sha256").update(shotBuf).digest("hex");',
        "const reportPath = resolve(join(process.cwd(), '.audit', 'e2e-desktop-report.json'));",
        'const report = {',
        '  schema: 1,',
        "  platform: 'desktop',",
        "  scope: 'full-accept',",
        '  startedAt: new Date().toISOString(),',
        '  finishedAt: new Date().toISOString(),',
        '  runtimeEvidence: { entryScript: "scripts/e2e-robot.mjs", cliInvocations: 1, realSubprocessesExecuted: 1, sandboxVerified: true },',
        '  screenshots: [shotRel],',
        "  contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['黄金行情正常', '系统状态正常'] },",
        '  visualInspection: { ok: true, inspectedSha256s: [shotSha] },',
        "  cases: [{ id: 'desktop-smoke', command: 'node scripts/e2e-robot.mjs', status: 'PASS', durationMs: 12, screenshot: shotRel, renderedText: '黄金行情正常' }],",
        '  metrics: { totalDurationMs: 12, worstTop3LatencyMs: [12] },',
        '  anomalies: [],',
        "  verdict: 'PASS',",
        '};',
        "writeFileSync(reportPath, JSON.stringify(report, null, 2) + '\\n', 'utf8');",
        'console.log(`STUDIO_QA_REPORT=${reportPath}`);',
        '',
      ].join('\n'),
      'utf8',
    );

    const receiptPath = join(proj, '.audit', 'runtime-verify-full-accept-desktop.json');
    const copyCmd = 'Copy-Item target/release/demo.exe $env:USERPROFILE\\Desktop\\demo.exe';

    const beforeCopy = callGate('pre-tool', {
      workspacePaths: [proj],
      toolCall: { name: 'run_command', args: { CommandLine: copyCmd } },
    });
    assert.equal(beforeCopy.out?.decision, 'deny');

    const fakeCargo = spawnSync(
      process.execPath,
      [gateScript, '--run-verified', '--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'cargo', 'test'],
      { cwd: KIT_ROOT, env: gateEnv, encoding: 'utf8', timeout: 15000 },
    );
    assert.notEqual(fakeCargo.status, 0);
    assert.equal(existsSync(receiptPath), false);

    const verifiedRun = spawnSync(
      process.execPath,
      [gateScript, '--run-verified', '--scope', 'full-accept', '--platform', 'desktop', '--project', proj, '--', 'node', 'scripts/e2e-robot.mjs'],
      { cwd: KIT_ROOT, env: gateEnv, encoding: 'utf8', timeout: 30000 },
    );
    assert.equal(verifiedRun.status, 0, `${verifiedRun.stdout}\n${verifiedRun.stderr}`);
    assert.equal(existsSync(receiptPath), true);
    const receipt = JSON.parse(readFileSync(receiptPath, 'utf8'));
    assert.equal(receipt.schema, 5);
    assert.equal(receipt.surfaceKind, 'gui');
    assert.equal(receipt.visualEvidence?.ok, true);
    assert.equal(receipt.contentIntegrity?.ok, true);
    assert.equal(receipt.ok, true);
    assert.equal(receipt.qaAudit?.ok, true);
    assert.equal(receipt.qaAudit?.violationCount, 0);
    assert.ok(Array.isArray(receipt.qaReportPaths) && receipt.qaReportPaths.length > 0);

    const afterVerifyCopy = callGate('pre-tool', {
      workspacePaths: [proj],
      toolCall: { name: 'run_command', args: { CommandLine: copyCmd } },
    });
    assert.equal(afterVerifyCopy.out?.decision, 'allow');

    callGate('post-tool', {
      workspacePaths: [proj],
      conversationId: 'test-parent-conv',
      toolCall: { name: 'manage_task', args: { Action: 'kill', TaskId: 'bg-task-9' } },
    });
    const afterKillCopy = callGate('pre-tool', {
      workspacePaths: [proj],
      toolCall: { name: 'run_command', args: { CommandLine: copyCmd } },
    });
    assert.equal(afterKillCopy.out?.decision, 'deny');

    const realReportOut = join(sb, 'real-full-accept-report.json');
    const { report, reportPath } = runFullAcceptRobot({
      kitRoot: KIT_ROOT,
      outPath: realReportOut,
      caseIds: [
        'C2_docs_manual_single_source',
        'C4_delivery_gate_redteam_probe',
        'C5_engine_anti_fake_green_probe',
        'C6_audit_projects_upgrade_probe',
      ],
    });
    assert.equal(report.verdict, 'PASS', JSON.stringify(report.anomalies));
    assert.equal(report.runtimeEvidence.sandboxVerified, true);
    assert.ok(report.runtimeEvidence.realSubprocessesExecuted >= 10);
    for (const c of report.cases) {
      assert.ok(Array.isArray(c.subprocesses) && c.subprocesses.length > 0, `${c.id} missing subprocesses`);
      assert.ok(c.subprocesses.every((sp) => sp.spawned === true && typeof sp.pid === 'number' && sp.pid > 0));
    }

    const auditRun = spawnSync(
      process.execPath,
      [engineScript, 'audit-qa-report', '--project', sb, '--report', reportPath],
      { cwd: KIT_ROOT, encoding: 'utf8', timeout: 30000 },
    );
    assert.equal(auditRun.status, 0, `${auditRun.stdout}\n${auditRun.stderr}`);
    const auditJson = JSON.parse(auditRun.stdout);
    assert.equal(auditJson.ok, true);
    assert.equal(auditJson.violationCount, 0);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});
