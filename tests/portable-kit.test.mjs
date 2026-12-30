import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmdirSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  EXPECTED_ENGINE_SHA,
  EXPECTED_OFFICIAL_TEST_COUNT,
  EXPECTED_PLUGIN_FILE_COUNT,
  EXPECTED_TREE_SHA,
  OPEN_SOURCE_PRIVACY_PATTERNS,
  parseCliArgs,
  PATH_ADAPTABLE_FILES,
  PLUGIN_DIR_NAME,
  PLUGIN_SHORT_ID,
  PLUGIN_VERSION,
  resolveKitPaths,
  sha256File,
  verifySourcePlugin,
} from '../scripts/lib/kit-utils.mjs';

const THIS_DIR = resolve(fileURLToPath(import.meta.url), '..');
const KIT_ROOT = resolve(THIS_DIR, '..');
const INSTALL_SCRIPT = join(KIT_ROOT, 'scripts', 'install.mjs');
const VERIFY_SCRIPT = join(KIT_ROOT, 'scripts', 'verify-install.mjs');
const UNINSTALL_SCRIPT = join(KIT_ROOT, 'scripts', 'uninstall.mjs');
const UPDATE_SCRIPT = join(KIT_ROOT, 'scripts', 'update.mjs');
const BATCH_SCRIPT = join(KIT_ROOT, 'scripts', 'bootstrap-batch.mjs');
const SYNC_DOCS_SCRIPT = join(KIT_ROOT, 'scripts', 'sync-docs-manual.mjs');

function walkAllFiles(dir, base = dir, out = []) {
  for (const ent of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (ent.name === '.git' || ent.name === '.audit' || ent.name === '.agents' || ent.name === 'node_modules') continue;
    const full = join(dir, ent.name);
    if (ent.isDirectory()) walkAllFiles(full, base, out);
    else if (ent.isFile()) out.push(relative(base, full).replace(/\\/g, '/'));
  }
  return out;
}

function runNode(scriptPath, args = []) {
  const cleanEnv = { ...process.env };
  delete cleanEnv.NODE_TEST_CONTEXT;
  return spawnSync(process.execPath, [scriptPath, ...args], {
    cwd: KIT_ROOT,
    env: cleanEnv,
    encoding: 'utf8',
    timeout: 420000,
  });
}

test(`1. 核心插件源件 ${EXPECTED_PLUGIN_FILE_COUNT} 文件纯 LF 与整树指纹 ${PLUGIN_SHORT_ID} 逐字节一致`, () => {
  const paths = resolveKitPaths({ kitRoot: KIT_ROOT });
  const res = verifySourcePlugin(paths);
  assert.equal(res.ok, true);
  assert.equal(res.fileCount, EXPECTED_PLUGIN_FILE_COUNT);
  assert.equal(res.pluginTreeSha256, EXPECTED_TREE_SHA);
  assert.equal(res.engineSha256, EXPECTED_ENGINE_SHA);
});

test('2. 开源公开仓隐私脱敏、.gitattributes 纯LF锁与离线手册检查', () => {
  const files = walkAllFiles(KIT_ROOT);
  const privateDrivesPat = OPEN_SOURCE_PRIVACY_PATTERNS.find((p) => p.name === 'PRIVATE_DRIVES');
  assert.ok(privateDrivesPat.re.test('D:\\\\mengren-desktop\\\\.venv\\\\Scripts\\\\python.exe'), '双反斜杠私人路径必须被捕获');
  assert.ok(privateDrivesPat.re.test('D:/mengren-desktop/app'), '正斜杠私人路径必须被捕获');
  assert.equal(privateDrivesPat.re.test('D:\\mengren-ai-master-studio\\README.md'), false, '本开源仓名不得误报');

  const pluginPrefix = `${PLUGIN_DIR_NAME}/mengren-master-studio/`;
  const violations = [];
  for (const rel of files) {
    if (rel === 'tests/portable-kit.test.mjs') continue;
    if (rel.startsWith(`${PLUGIN_DIR_NAME}/`)) {
      if (rel.endsWith('/assets/logo.svg')) continue;
      const pluginRel = rel.startsWith(pluginPrefix) ? rel.slice(pluginPrefix.length) : rel;
      const isAdaptableAnchor = PATH_ADAPTABLE_FILES.has(pluginRel);
      const text = readFileSync(join(KIT_ROOT, rel), 'utf8');
      for (const pat of OPEN_SOURCE_PRIVACY_PATTERNS) {
        if (pat.name === 'PRIVATE_DIR') continue;
        if (isAdaptableAnchor && (pat.name === 'WINDOWS_ADMIN_PATH' || pat.name === 'HARDCODED_WIN_USER_PATH')) continue;
        if (pat.re.test(text)) violations.push(`${rel}:${pat.name}`);
      }
      continue;
    }
    const text = readFileSync(join(KIT_ROOT, rel), 'utf8');
    for (const pat of OPEN_SOURCE_PRIVACY_PATTERNS) {
      if (pat.re.test(text)) violations.push(`${rel}:${pat.name}`);
    }
  }
  assert.deepEqual(violations, [], `发现未脱敏或隐私泄露: ${violations.join(', ')}`);

  const gitattrs = readFileSync(join(KIT_ROOT, '.gitattributes'), 'utf8');
  assert.ok(gitattrs.includes(`${PLUGIN_DIR_NAME}/** text eol=lf`));

  const requiredBats = ['一键安装.bat', '一键同步全部AI软件.bat', '一键更新并重装.bat', '一键检查环境.bat', '一键卸载与回滚.bat'];
  const rootBats = readdirSync(KIT_ROOT).filter((name) => /\.bat$/i.test(name)).sort();
  for (const bat of requiredBats) {
    assert.ok(rootBats.includes(bat), `缺少必需批处理入口: ${bat}`);
  }
  for (const bat of rootBats) {
    const buf = readFileSync(join(KIT_ROOT, bat));
    assert.ok(buf.length > 100, `${bat} 不应为空`);
    assert.ok(!(buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf), `${bat} 不应含 UTF-8 BOM`);
    let crlfCount = 0;
    let bareLfCount = 0;
    for (let i = 0; i < buf.length; i++) {
      if (buf[i] === 0x0a) {
        if (i > 0 && buf[i - 1] === 0x0d) crlfCount++;
        else bareLfCount++;
      }
    }
    assert.equal(bareLfCount, 0, `${bat} 不得含裸 LF（实际 ${bareLfCount} 处）`);
    assert.ok(crlfCount > 0, `${bat} 必须为纯 CRLF（至少 1 处 CRLF）`);
    assert.ok(buf.toString('utf8').includes('chcp 65001'), `${bat} 必须设置 UTF-8 代码页`);
  }

  const html = readFileSync(
    join(KIT_ROOT, '04-安装指南与方法论传授手册', '一图看懂-AI大师独立接管体系实战手册.html'),
    'utf8',
  );
  assert.ok(html.includes('<!DOCTYPE html>') && html.includes('copyText('));
  assert.ok(!/<(?:script|link)[^>]*(?:src|href)=["']https?:\/\//i.test(html));
});

test(`3. 模拟全新跨用户名电脑完整安装、路径适配、${EXPECTED_OFFICIAL_TEST_COUNT}项回归口径、断点钩子与干净卸载`, () => {
  const sandbox = mkdtempSync(join(tmpdir(), 'studio-repo-alice-'));
  const aliceHome = join(sandbox, 'UserAlice');
  mkdirSync(aliceHome, { recursive: true });
  try {
    const dryRun = runNode(INSTALL_SCRIPT, ['--target-home', aliceHome, '--with-recommended-rules', '--dry-run', '--yes']);
    assert.equal(dryRun.status, 0, dryRun.stderr);
    assert.equal(existsSync(join(aliceHome, '.gemini')), false);

    const inst = runNode(INSTALL_SCRIPT, ['--target-home', aliceHome, '--with-recommended-rules', '--skip-tests', '--yes']);
    assert.equal(inst.status, 0, `${inst.stdout}\n${inst.stderr}`);
    const instJson = JSON.parse(inst.stdout);
    assert.equal(instJson.ok, true);
    assert.equal(instJson.pathAdapted, true);
    assert.equal(instJson.verification.checks.pluginIntegrity.engineSha256, EXPECTED_ENGINE_SHA);
    assert.equal(instJson.verification.checks.preToolGuard.ok, true);
    assert.equal(instJson.verification.checks.probesAndMicrokernel.ok, true);
    assert.equal(instJson.verification.checks.globalAutomationAndCheckpoints.ok, true);
    const aliceProbesPath = join(aliceHome, '.gemini', 'config', 'tools', 'studio-probes.mjs');
    assert.equal(existsSync(aliceProbesPath), true, '安装后必须部署 tools/studio-probes.mjs');

    const standaloneVerify = runNode(VERIFY_SCRIPT, ['--target-home', aliceHome, '--skip-tests']);
    assert.equal(standaloneVerify.status, 0, standaloneVerify.stderr);

    const uninst = runNode(UNINSTALL_SCRIPT, ['--target-home', aliceHome]);
    assert.equal(uninst.status, 0, uninst.stderr);
    assert.equal(existsSync(join(aliceHome, '.gemini', 'config', 'plugins', 'mengren-master-studio')), false);
    assert.equal(existsSync(aliceProbesPath), false, '干净卸载后必须移除 tools/studio-probes.mjs');
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
});

test('4. 模拟已有自定义配置的旧电脑安全合并安装并完整无损回滚', () => {
  const sandbox = mkdtempSync(join(tmpdir(), 'studio-repo-bob-'));
  const bobHome = join(sandbox, 'UserBob');
  const bobCfg = join(bobHome, '.gemini', 'config');
  mkdirSync(join(bobCfg, 'plugins', 'mengren-master-studio'), { recursive: true });
  mkdirSync(join(bobCfg, 'plugins', 'other-plugin'), { recursive: true });
  try {
    const customGemini = '# Bob 自己的全局规则\nDO_NOT_OVERWRITE\n';
    writeFileSync(join(bobCfg, 'GEMINI.md'), customGemini, 'utf8');
    writeFileSync(join(bobCfg, 'plugins', 'other-plugin', 'plugin.json'), '{"name":"other"}\n', 'utf8');
    writeFileSync(join(bobCfg, 'plugins', 'mengren-master-studio', 'old.txt'), 'OLD\n', 'utf8');
    const customHooks = { 'bob-hook': { SessionStart: [{ type: 'command', command: 'echo bob' }] } };
    writeFileSync(join(bobCfg, 'hooks.json'), JSON.stringify(customHooks, null, 2) + '\n', 'utf8');

    const bobProbesPath = join(bobCfg, 'tools', 'studio-probes.mjs');
    assert.equal(existsSync(bobProbesPath), false);

    const inst = runNode(INSTALL_SCRIPT, ['--target-home', bobHome, '--with-recommended-rules', '--skip-tests', '--yes']);
    assert.equal(inst.status, 0, `${inst.stdout}\n${inst.stderr}`);
    assert.equal(readFileSync(join(bobCfg, 'GEMINI.md'), 'utf8'), customGemini);
    assert.equal(existsSync(bobProbesPath), true, '合并安装后必须写入 tools/studio-probes.mjs');
    const mergedHooks = JSON.parse(readFileSync(join(bobCfg, 'hooks.json'), 'utf8'));
    assert.ok(mergedHooks['bob-hook'] && mergedHooks['mengren-studio-session-context']);

    const rb = runNode(UNINSTALL_SCRIPT, ['--target-home', bobHome, '--restore-backup']);
    assert.equal(rb.status, 0, `${rb.stdout}\n${rb.stderr}`);
    assert.equal(readFileSync(join(bobCfg, 'plugins', 'mengren-master-studio', 'old.txt'), 'utf8'), 'OLD\n');
    assert.deepEqual(JSON.parse(readFileSync(join(bobCfg, 'hooks.json'), 'utf8')), customHooks);
    assert.equal(existsSync(bobProbesPath), false, '无损回滚后必须清理原环境不存在的 tools/studio-probes.mjs');

    mkdirSync(join(bobCfg, 'tools'), { recursive: true });
    writeFileSync(bobProbesPath, '// bob-legacy-probes\n', 'utf8');
    const inst2 = runNode(INSTALL_SCRIPT, ['--target-home', bobHome, '--with-recommended-rules', '--skip-tests', '--yes']);
    assert.equal(inst2.status, 0, `${inst2.stdout}\n${inst2.stderr}`);
    assert.ok(readFileSync(bobProbesPath, 'utf8').includes('verifyGuiSnapshotSync'));
    const rb2 = runNode(UNINSTALL_SCRIPT, ['--target-home', bobHome, '--restore-backup']);
    assert.equal(rb2.status, 0, `${rb2.stdout}\n${rb2.stderr}`);
    assert.equal(readFileSync(bobProbesPath, 'utf8'), '// bob-legacy-probes\n', '无损回滚后必须还原原有 tools/studio-probes.mjs');
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
});

test('5. 既有 hooks.json 损坏时拒写并自动回滚保护原环境', () => {
  const sandbox = mkdtempSync(join(tmpdir(), 'studio-repo-charlie-'));
  const charlieHome = join(sandbox, 'UserCharlie');
  const charlieCfg = join(charlieHome, '.gemini', 'config');
  mkdirSync(join(charlieCfg, 'plugins', 'mengren-master-studio'), { recursive: true });
  try {
    writeFileSync(join(charlieCfg, 'plugins', 'mengren-master-studio', 'keep.txt'), 'KEEP\n', 'utf8');
    writeFileSync(join(charlieCfg, 'hooks.json'), '{broken', 'utf8');

    const inst = runNode(INSTALL_SCRIPT, ['--target-home', charlieHome, '--skip-tests', '--yes']);
    assert.notEqual(inst.status, 0);
    assert.equal(readFileSync(join(charlieCfg, 'hooks.json'), 'utf8'), '{broken');
    assert.equal(readFileSync(join(charlieCfg, 'plugins', 'mengren-master-studio', 'keep.txt'), 'utf8'), 'KEEP\n');
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
});

test('6. bootstrap-batch.mjs 跨技术栈批量初始化且严格跳过敏感子目录', () => {
  const sandbox = mkdtempSync(join(tmpdir(), 'studio-repo-batch-'));
  const ws = join(sandbox, 'projects');
  try {
    mkdirSync(join(ws, 'node-app'), { recursive: true });
    writeFileSync(join(ws, 'node-app', 'package.json'), '{"name":"node-app"}\n', 'utf8');
    mkdirSync(join(ws, 'py-app'), { recursive: true });
    writeFileSync(join(ws, 'py-app', 'requirements.txt'), 'pytest\n', 'utf8');
    mkdirSync(join(ws, 'private', 'secret'), { recursive: true });
    writeFileSync(join(ws, 'private', 'secret', 'package.json'), '{"name":"secret"}\n', 'utf8');

    const run = runNode(BATCH_SCRIPT, [ws]);
    assert.equal(run.status, 0, run.stderr);
    const json = JSON.parse(run.stdout);
    assert.equal(json.ok, true);
    assert.equal(json.discoveredCount, 2);
    assert.equal(existsSync(join(ws, 'private', 'secret', '.agents')), false);
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
});

test('7. v1.4.0 物理分权/六位一体播报/引擎CLI 与 HTML 手册完整保真回归检查', () => {
  const paths = resolveKitPaths({ kitRoot: KIT_ROOT });
  const readPlugin = (rel) => readFileSync(join(paths.srcPluginDir, rel), 'utf8');

  assert.equal(JSON.parse(readPlugin('plugin.json')).version, PLUGIN_VERSION);
  assert.match(readPlugin('rules/AGENTS.md'), /六位一体实名播报/);
  assert.match(readPlugin('rules/AGENTS.md'), /五岗物理分权/);
  assert.match(readPlugin('skills/pstack-mode/SKILL.md'), /最常用命令速查/);
  assert.match(readPlugin('skills/pstack-boss-brief/SKILL.md'), /六岗出场实名明细/);
  assert.match(readPlugin('agents/pstack-qa-monkey.md'), /严禁临时探针冒充全功能验收机器人/);
  assert.match(readPlugin('agents/pstack-qa-monkey.md'), /studio-probes/);
  assert.match(readPlugin('skills/pstack-clarify/SKILL.md'), /反拍马屁与先挑刺压力测试/);
  assert.match(readPlugin('skills/pstack-architect/SKILL.md'), /破局催化与落地就绪双审/);
  assert.match(readPlugin('skills/pstack-architect/SKILL.md'), /失忆金鱼盲审/);
  assert.match(readPlugin('skills/pstack-architect/SKILL.md'), /not run/);
  assert.match(readPlugin('agents/pstack-architect.md'), /失忆盲审模式/);
  assert.match(readPlugin('skills/pstack-arena/SKILL.md'), /金鱼盲审/);
  assert.match(readPlugin('skills/pstack-no-prose/SKILL.md'), /文档-代码漂移巡检/);
  assert.match(readPlugin('skills/pstack-mode/SKILL.md'), /按任务安全回滚/);
  assert.match(readPlugin('skills/pstack-mode/SKILL.md'), /git revert --no-edit/);

  const html = readFileSync(
    join(KIT_ROOT, '04-安装指南与方法论传授手册', '一图看懂-AI大师独立接管体系实战手册.html'),
    'utf8',
  );
  assert.match(html, /派 3 步以上正式干活任务时/);
  assert.match(html, /v1\.4\.0/);
  assert.match(html, /v1\.4\.1/);
  assert.ok(html.includes(PLUGIN_SHORT_ID));
  assert.match(html, /确定性治理引擎（studio-engine\.mjs）/);
  assert.match(html, /五岗物理分权/);
  assert.match(html, /六位一体实名播报/);
  assert.match(html, /<link rel="icon" type="image\/png" href="data:image\/png;base64,/);
  assert.match(html, /<img class="brand-logo" src="data:image\/png;base64,/);
  assert.ok(!html.includes('👑 AI 大师一站式手册'));

  const logoSvg = readPlugin('assets/logo.svg');
  assert.match(logoSvg, /<image href="data:image\/png;base64,/);
  assert.ok(!logoSvg.includes('M68 156 L80 94'));
  assert.match(html, /16 大一键复制派活口令库/);
  assert.match(html, /id="p12"/);
  assert.match(html, /id="p13"/);
  assert.match(html, /id="p14"/);
  assert.match(html, /id="p15"/);
  assert.match(html, /id="p16"/);
  assert.match(html, /一键同步全部AI软件\.bat/);
  const readme = readFileSync(join(KIT_ROOT, 'README.md'), 'utf8');
  const pkgVersion = JSON.parse(readFileSync(join(KIT_ROOT, 'package.json'), 'utf8')).version;
  assert.ok(readme.includes(`v${pkgVersion}`), `README.md 必须包含当前版本号 v${pkgVersion}`);
  assert.ok(readme.includes(PLUGIN_SHORT_ID), `README.md 必须包含当前基线短指纹 ${PLUGIN_SHORT_ID}`);
  assert.match(readme, /六位一体实名播报/);
  assert.equal(PLUGIN_VERSION, pkgVersion);
  assert.ok(EXPECTED_PLUGIN_FILE_COUNT >= 50, `核心插件文件数应 >= 50，实际=${EXPECTED_PLUGIN_FILE_COUNT}`);
  assert.ok(EXPECTED_OFFICIAL_TEST_COUNT >= 80, `官方测试数应 >= 80，实际=${EXPECTED_OFFICIAL_TEST_COUNT}`);
});

test('8. CLI --home 等价别名、未知参数/缺值强报错 exit 2 与 Junction 入口独立执行', () => {
  const sandbox = mkdtempSync(join(tmpdir(), 'studio-cli-hardening-'));
  const fakeHome = join(sandbox, 'FakeHome');
  const fakeWs = join(sandbox, 'ws');
  const scriptsJunction = join(sandbox, 'scripts-junction');
  mkdirSync(join(fakeHome, '.gemini', 'config', 'plugins', 'mengren-master-studio'), { recursive: true });
  mkdirSync(join(fakeWs, 'demo-node'), { recursive: true });
  try {
    assert.equal(parseCliArgs(['--home', fakeHome]).targetHome, fakeHome);
    assert.equal(parseCliArgs([`--home=${fakeHome}`]).targetHome, fakeHome);
    assert.equal(parseCliArgs([`--target-home=${fakeHome}`]).targetHome, fakeHome);
    assert.throws(() => parseCliArgs(['--bogus-flag']), (e) => e.code === 'UNKNOWN_CLI_FLAG');
    assert.throws(() => parseCliArgs(['--home']), (e) => e.code === 'MISSING_CLI_FLAG_VALUE');
    assert.throws(() => parseCliArgs(['--home', '--dry-run']), (e) => e.code === 'MISSING_CLI_FLAG_VALUE');

    const dummyPath = join(fakeHome, '.gemini', 'config', 'plugins', 'mengren-master-studio', 'dummy.txt');
    writeFileSync(dummyPath, 'x\n', 'utf8');
    mkdirSync(join(fakeHome, '.gemini', 'antigravity'), { recursive: true });
    writeFileSync(
      join(fakeHome, '.gemini', 'antigravity', 'studio-portable-install.json'),
      JSON.stringify(
        {
          schema: 3,
          homeDir: resolve(fakeHome),
          targetPluginDir: join(fakeHome, '.gemini', 'config', 'plugins', 'mengren-master-studio'),
          ownedPluginFiles: { 'dummy.txt': sha256File(dummyPath) },
          ownedConfigFiles: {},
          syncedMultiAiTargets: [],
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    writeFileSync(
      join(fakeHome, '.gemini', 'config', 'hooks.json'),
      JSON.stringify({ 'keep-user': { SessionStart: [] }, 'mengren-studio-session-context': { SessionStart: [] } }, null, 2),
      'utf8',
    );
    writeFileSync(join(fakeWs, 'demo-node', 'package.json'), '{"name":"demo-node"}\n', 'utf8');

    symlinkSync(join(KIT_ROOT, 'scripts'), scriptsJunction, process.platform === 'win32' ? 'junction' : 'dir');

    const batchViaJunction = runNode(join(scriptsJunction, 'bootstrap-batch.mjs'), ['--home', fakeHome, '--dry-run', fakeWs]);
    assert.equal(batchViaJunction.status, 0, batchViaJunction.stderr);
    assert.equal(JSON.parse(batchViaJunction.stdout).discoveredCount, 1);

    const uninstByHome = runNode(join(scriptsJunction, 'uninstall.mjs'), ['--home', fakeHome]);
    assert.equal(uninstByHome.status, 0, uninstByHome.stderr);
    const uninstJson = JSON.parse(uninstByHome.stdout);
    assert.equal(uninstJson.ok, true);
    assert.equal(uninstJson.homeDir, resolve(fakeHome));
    assert.equal(existsSync(join(fakeHome, '.gemini', 'config', 'plugins', 'mengren-master-studio')), false);
    const leftHooks = JSON.parse(readFileSync(join(fakeHome, '.gemini', 'config', 'hooks.json'), 'utf8'));
    assert.ok('keep-user' in leftHooks && !('mengren-studio-session-context' in leftHooks));

    const verifyMissingViaJunction = runNode(join(scriptsJunction, 'verify-install.mjs'), [`--home=${fakeHome}`, '--skip-tests']);
    assert.equal(verifyMissingViaJunction.status, 1);
    const verifyMissingJson = JSON.parse(verifyMissingViaJunction.stdout);
    assert.equal(verifyMissingJson.ok, false);
    assert.equal(verifyMissingJson.homeDir, resolve(fakeHome));

    for (const scriptPath of [INSTALL_SCRIPT, UNINSTALL_SCRIPT, VERIFY_SCRIPT, UPDATE_SCRIPT, BATCH_SCRIPT]) {
      const bogus = runNode(scriptPath, ['--home', fakeHome, '--bogus-flag']);
      assert.equal(bogus.status, 2, `${scriptPath} must exit 2 on unknown flag`);
      assert.ok(bogus.stderr.includes('UNKNOWN_CLI_FLAG'), `${scriptPath} stderr should mention UNKNOWN_CLI_FLAG`);

      const missingVal = runNode(scriptPath, ['--home']);
      assert.equal(missingVal.status, 2, `${scriptPath} must exit 2 when --home value missing`);
      assert.ok(missingVal.stderr.includes('MISSING_CLI_FLAG_VALUE'), `${scriptPath} stderr should mention MISSING_CLI_FLAG_VALUE`);
    }
    const updateDryRun = runNode(UPDATE_SCRIPT, ['--with-recommended-rules', '--yes', '--skip-pull', '--dry-run', '--home', fakeHome]);
    assert.equal(updateDryRun.status, 0, `${updateDryRun.stdout}\n${updateDryRun.stderr}`);
    const updateDryJson = JSON.parse(updateDryRun.stdout);
    assert.equal(updateDryJson.ok, true);
    assert.equal(updateDryJson.dryRun, true);
    assert.equal(updateDryJson.withRecommendedRules, true);
    assert.equal(updateDryJson.homeDir, resolve(fakeHome));

    const updateDryMulti = runNode(UPDATE_SCRIPT, ['--with-recommended-rules', '--yes', '--sync-multi-ai', '--skip-pull', '--dry-run', '--home', fakeHome]);
    assert.equal(updateDryMulti.status, 0, `${updateDryMulti.stdout}\n${updateDryMulti.stderr}`);
    assert.equal(JSON.parse(updateDryMulti.stdout).ok, true);

    assert.equal(existsSync(join(fakeHome, '.gemini', 'config', 'plugins', 'mengren-master-studio')), false);
  } finally {
    if (existsSync(scriptsJunction)) {
      try { unlinkSync(scriptsJunction); } catch { rmdirSync(scriptsJunction); }
    }
    rmSync(sandbox, { recursive: true, force: true });
  }
});

test('9. CLI --home 完整安装、Junction 验证与卸载闭环', () => {
  const sandbox = mkdtempSync(join(tmpdir(), 'studio-cli-home-e2e-'));
  const fakeHome = join(sandbox, 'FakeHomeE2E');
  const scriptsJunction = join(sandbox, 'scripts-junction-e2e');
  mkdirSync(fakeHome, { recursive: true });
  try {
    const dryByHome = runNode(INSTALL_SCRIPT, ['--home', fakeHome, '--dry-run', '--yes']);
    assert.equal(dryByHome.status, 0, dryByHome.stderr);
    assert.equal(JSON.parse(dryByHome.stdout).homeDir, resolve(fakeHome));
    assert.equal(existsSync(join(fakeHome, '.gemini')), false);

    const instByHome = runNode(INSTALL_SCRIPT, [`--home=${fakeHome}`, '--skip-tests', '--yes']);
    assert.equal(instByHome.status, 0, `${instByHome.stdout}\n${instByHome.stderr}`);
    assert.equal(JSON.parse(instByHome.stdout).homeDir, resolve(fakeHome));
    assert.equal(existsSync(join(fakeHome, '.gemini', 'config', 'plugins', 'mengren-master-studio')), true);

    symlinkSync(join(KIT_ROOT, 'scripts'), scriptsJunction, process.platform === 'win32' ? 'junction' : 'dir');
    const verifyViaJunction = runNode(join(scriptsJunction, 'verify-install.mjs'), ['--home', fakeHome, '--skip-tests']);
    assert.equal(verifyViaJunction.status, 0, verifyViaJunction.stderr);
    assert.equal(JSON.parse(verifyViaJunction.stdout).ok, true);

    const uninstByHome = runNode(UNINSTALL_SCRIPT, ['--home', fakeHome]);
    assert.equal(uninstByHome.status, 0, uninstByHome.stderr);
    assert.equal(existsSync(join(fakeHome, '.gemini', 'config', 'plugins', 'mengren-master-studio')), false);
  } finally {
    if (existsSync(scriptsJunction)) {
      try { unlinkSync(scriptsJunction); } catch { rmdirSync(scriptsJunction); }
    }
    rmSync(sandbox, { recursive: true, force: true });
  }
});

test('10. v1.4.1 实战照妖镜 4 大子模块、第 16 条纠偏口令与 GitHub Pages 单源零漂移永久门禁', async () => {
  const srcHtmlPath = join(KIT_ROOT, '04-安装指南与方法论传授手册', '一图看懂-AI大师独立接管体系实战手册.html');
  const docsIndexPath = join(KIT_ROOT, 'docs', 'index.html');
  const docsNojekyllPath = join(KIT_ROOT, 'docs', '.nojekyll');
  const pagesUrl = 'https://longpeng1413.github.io/mengren-ai-master-studio/';

  const srcBuf = readFileSync(srcHtmlPath);
  const html = srcBuf.toString('utf8');
  assert.ok(!srcBuf.includes(13), '权威 HTML 手册必须为纯 LF');
  assert.match(html, /id="mirror"/);
  assert.match(html, /href="#mirror"/);
  for (const tier of ['L0', 'L1', 'L2', 'L3', 'L4']) {
    assert.match(html, new RegExp(`\\b${tier}\\b`), `缺少分级 ${tier} 说明`);
  }
  const mirrorIdx = html.indexOf('id="mirror"');
  const verifyIdx = html.indexOf('id="verify"');
  assert.ok(mirrorIdx > 0 && verifyIdx > mirrorIdx, '实战照妖镜必须位于 #verify 之前');
  const mirrorHtml = html.slice(mirrorIdx, verifyIdx);
  assert.match(mirrorHtml, /pstack-architect/);
  assert.match(mirrorHtml, /pstack-comment-sicko/);
  assert.match(mirrorHtml, /pstack-qa-monkey/);
  assert.ok(!/<details\b/i.test(html), '严禁使用 <details> 默认折叠核心内容');

  const okCardIdx = mirrorHtml.indexOf('demo-ok');
  const badCardIdx = mirrorHtml.indexOf('demo-bad');
  assert.ok(okCardIdx > 0 && badCardIdx > okCardIdx, '必须包含左绿右红两张高拟真示范卡（demo-ok / demo-bad）');
  const okCardHtml = mirrorHtml.slice(okCardIdx, badCardIdx);
  const badCardHtml = mirrorHtml.slice(badCardIdx);
  for (const role of ['1.', '2.', '3.', '4.', '5.', '6.', 'studio-engine.mjs']) {
    assert.ok(okCardHtml.includes(role), `示范绿卡缺少 ${role}`);
  }
  assert.match(badCardHtml, /SKIP/);
  assert.match(badCardHtml, /跳过.*引擎|studio-engine/);
  assert.match(badCardHtml, /老板当测试员|老板.*测/);
  assert.match(badCardHtml, /只说[“"]我[”"]/);

  assert.match(mirrorHtml, /一键检查环境\.bat/);
  assert.match(mirrorHtml, /gate-circuit-breaker\.json/);
  assert.match(mirrorHtml, /copyText\('p16',\s*this\)/);

  const copyFnMatch = html.match(/function copyText\([^)]*\)\s*\{[\s\S]*?\}/);
  assert.ok(copyFnMatch && copyFnMatch[0].includes('textContent'), 'copyText 必须支持 textContent 防止隐藏元素复制退化');

  const desktopScrollMatch = html.match(/^\s*section\s*\{[^}]*scroll-margin-top:\s*(\d+)px/m);
  assert.ok(desktopScrollMatch && Number(desktopScrollMatch[1]) >= 100, '桌面端 section scroll-margin-top 必须 >= 100px 以避开粘性顶栏');
  const mobileTopbarMedia = html.match(/@media\s*\(max-width:\s*900px\)\s*\{[\s\S]*?\n\s*\}/);
  assert.ok(
    mobileTopbarMedia &&
      /\.topbar\s*\{\s*position:\s*static;\s*\}/.test(mobileTopbarMedia[0]) &&
      /section\s*\{\s*scroll-margin-top:\s*16px;\s*\}/.test(mobileTopbarMedia[0]),
    '窄屏 <=900px 必须取消 .topbar 粘性并收敛 section scroll-margin-top 防止遮挡标题',
  );
  const rescueMedia = html.match(/@media\s*\(max-width:\s*680px\)\s*\{[\s\S]*?\n\s*\}/);
  assert.ok(
    rescueMedia && /\.rescue-bar-text\s*\{\s*flex:\s*0\s+1\s+auto;\s*\}/.test(rescueMedia[0]),
    '窄屏 <=680px 必须重置 .rescue-bar-text { flex: 0 1 auto; } 防止列方向出现空白断层',
  );

  assert.equal(existsSync(docsIndexPath), true, '缺少 docs/index.html');
  assert.equal(existsSync(docsNojekyllPath), true, '缺少 docs/.nojekyll');
  assert.equal(readFileSync(docsNojekyllPath).length, 0, 'docs/.nojekyll 必须为 0 字节');
  const docsBuf = readFileSync(docsIndexPath);
  assert.equal(srcBuf.equals(docsBuf), true, 'docs/index.html 必须与权威 HTML 逐字节一致');
  assert.ok(!docsBuf.includes(13), 'docs/index.html 必须为纯 LF');
  assert.ok(!/<(?:script|link)[^>]*(?:src|href)=["']https?:\/\//i.test(docsBuf.toString('utf8')), 'docs/index.html 严禁外部 script/link');

  const checkRun = runNode(SYNC_DOCS_SCRIPT, ['--check']);
  assert.equal(checkRun.status, 0, `${checkRun.stdout}\n${checkRun.stderr}`);
  const checkJson = JSON.parse(checkRun.stdout);
  assert.equal(checkJson.ok, true);

  const bogusRun = runNode(SYNC_DOCS_SCRIPT, ['--bogus-flag']);
  assert.equal(bogusRun.status, 2);
  assert.ok(bogusRun.stderr.includes('UNKNOWN_CLI_FLAG'));

  const { checkDocsManualSync, syncDocsManual, MANUAL_SOURCE_REL, DOCS_INDEX_REL } = await import('../scripts/sync-docs-manual.mjs');
  const sandbox = mkdtempSync(join(tmpdir(), 'studio-docs-sync-'));
  try {
    const sandboxSrc = join(sandbox, MANUAL_SOURCE_REL);
    mkdirSync(resolve(sandboxSrc, '..'), { recursive: true });
    writeFileSync(sandboxSrc, srcBuf);

    const synced = syncDocsManual({ kitRoot: sandbox });
    assert.equal(synced.ok, true);
    assert.equal(checkDocsManualSync(sandbox).ok, true);

    const sandboxDst = join(sandbox, DOCS_INDEX_REL);
    writeFileSync(sandboxDst, Buffer.concat([readFileSync(sandboxDst), Buffer.from(' ')]));
    const drifted = checkDocsManualSync(sandbox);
    assert.equal(drifted.ok, false);
    assert.ok(Array.isArray(drifted.errors) && drifted.errors.length > 0);
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }

  const readme = readFileSync(join(KIT_ROOT, 'README.md'), 'utf8');
  assert.ok(readme.includes(pagesUrl), 'README.md 必须包含 GitHub Pages 在线直看 URL');
  assert.ok(html.includes(pagesUrl), '权威 HTML 必须包含 GitHub Pages 在线直看 URL');
  assert.match(readme, /实战照妖镜/);
  assert.match(readme, /16 大/);
});

test('11. v1.5.0 反假绿确定性审计与双单连坐永久保真门禁', () => {
  const paths = resolveKitPaths({ kitRoot: KIT_ROOT });
  const readPlugin = (rel) => readFileSync(join(paths.srcPluginDir, rel), 'utf8');

  const afgTestPath = join(paths.srcPluginDir, 'tests', 'anti-fake-green.test.mjs');
  assert.equal(existsSync(afgTestPath), true, '冻结核心插件缺少 tests/anti-fake-green.test.mjs');
  assert.match(readPlugin('tests/anti-fake-green.test.mjs'), /audit-qa-report/);
  assert.match(readPlugin('skills/pstack-mode/scripts/studio-engine.mjs'), /audit-qa-report/);
  assert.match(readPlugin('agents/pstack-qa-monkey.md'), /QA_SCRIPT_DEFECT/);
  assert.match(readPlugin('agents/pstack-qa-monkey.md'), /audit-qa-report/);
  assert.match(readPlugin('rules/AGENTS.md'), /总管二次独立核验/);
  assert.match(readPlugin('rules/AGENTS.md'), /放水连坐双修/);
  assert.match(readPlugin('skills/pstack-verify-builder/SKILL.md'), /反假绿.*验证机器人四大铁律骨架/);
  assert.match(readPlugin('skills/pstack-correct/SKILL.md'), /QA 放水假绿双修硬化闭环/);

  const readme = readFileSync(join(KIT_ROOT, 'README.md'), 'utf8');
  const html = readFileSync(
    join(KIT_ROOT, '04-安装指南与方法论传授手册', '一图看懂-AI大师独立接管体系实战手册.html'),
    'utf8',
  );
  const curVerTag = `v${PLUGIN_VERSION}`;
  for (const [label, content, tokens] of [
    ['README.md', readme, [curVerTag, 'audit-qa-report', PLUGIN_SHORT_ID]],
    ['权威 HTML 手册', html, ['v1.5.0', 'v2.0.0', curVerTag, 'audit-qa-report', PLUGIN_SHORT_ID]],
  ]) {
    for (const token of tokens) {
      assert.ok(content.includes(token), `${label} 缺少必含标识: ${token}`);
    }
  }
});

test('12. v1.6.0 原生多端支持 + 反假绿 2.0 + 三层机器人保真校验', async () => {
  const paths = resolveKitPaths({ kitRoot: KIT_ROOT });
  const readPlugin = (rel) => readFileSync(join(paths.srcPluginDir, rel), 'utf8');

  assert.equal(
    existsSync(join(paths.srcPluginDir, 'tests', 'v1-6-native-workspace.test.mjs')),
    true,
    '冻结核心插件缺少 tests/v1-6-native-workspace.test.mjs',
  );
  const engineCode = readPlugin('skills/pstack-mode/scripts/studio-engine.mjs');
  for (const symbol of [
    'discoverCargoWorkspaceMembers',
    'deferContractRequirements',
    'loadAndVerifyRequirementBindingManifest',
    'splitClausesRespectingBrackets',
  ]) {
    assert.ok(engineCode.includes(symbol), `studio-engine.mjs 缺少 v1.6.0 核心导出: ${symbol}`);
  }
  const verifySkillMd = readPlugin('skills/pstack-verify-builder/SKILL.md');
  for (const token of ['原生多端三层规范', 'allowedIgnoredTests', 'filledRatio', 'allowColdMask', 'intake --defer', 'studio-probes']) {
    assert.ok(verifySkillMd.includes(token), `pstack-verify-builder/SKILL.md 缺少 v1.6.0~v2.0.0 规范词: ${token}`);
  }

  const bootstrapCode = readFileSync(join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-project-bootstrap.mjs'), 'utf8');
  assert.ok(bootstrapCode.includes('resolveStudioVersionLabel'));
  assert.ok(bootstrapCode.includes('resolveCurrentStudioBaselineId()'));
  assert.ok(bootstrapCode.includes('parseCargoWorkspaceMembers'));
  const { resolveCurrentStudioBaselineId } = await import('../02-全局自动化配套层/tools/studio-project-bootstrap.mjs');
  assert.equal(resolveCurrentStudioBaselineId(), PLUGIN_SHORT_ID);

  const sessionHookCode = readFileSync(join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-session-start-hook.mjs'), 'utf8');
  assert.ok(sessionHookCode.includes('resolveStudioVersionLabel'));

  const gateHookCode = readFileSync(join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-delivery-gate-hook.mjs'), 'utf8');
  assert.ok(gateHookCode.includes('extractExplicitOutputPathsFromCommand'));
  for (const sym of [
    'detectEvidenceFilePlatforms',
    'isBuildGeneratedPath',
    'detectShellProtectedWriteTamper',
    'isZeroDiffVerifiedReleaseEligible',
    'extractEarlyStopIdentity',
    'reconcileCircuitBreaker',
    'reconcileCrossSessionState',
  ]) {
    assert.ok(gateHookCode.includes(sym), `studio-delivery-gate-hook.mjs 缺少核心导出: ${sym}`);
  }
  const microkernelHookCode =
    readPlugin('skills/pstack-mode/core/blocker-circuit.mjs') +
    readPlugin('skills/pstack-mode/hooks/post-tool.mjs') +
    readPlugin('skills/pstack-mode/hooks/stop.mjs');
  for (const sym of ['lastCandidateBuildAtByPlatform', 'GUI_VISUAL_INSPECTION_MISSING']) {
    assert.ok(microkernelHookCode.includes(sym), `微内核 hooks/core 缺少核心字段/错误码: ${sym}`);
  }

  const readme = readFileSync(join(KIT_ROOT, 'README.md'), 'utf8');
  const html = readFileSync(
    join(KIT_ROOT, '04-安装指南与方法论传授手册', '一图看懂-AI大师独立接管体系实战手册.html'),
    'utf8',
  );
  const curVerTag = `v${PLUGIN_VERSION}`;
  for (const [label, content, tokens] of [
    [
      'README.md',
      readme,
      [curVerTag, 'Cargo Workspace', 'DEFERRED', '反假绿 4.0', 'schema: 5', '门禁 9', 'studio-probes', 'report-blocker', 'productCodeDigest', 'GateStateV4', 'preprod_deploy', 'reconcileCircuitBreaker', PLUGIN_SHORT_ID],
    ],
    [
      '权威 HTML 手册',
      html,
      [curVerTag, 'treeDigest', 'Cargo Workspace', 'DEFERRED', '反假绿 4.0', 'schema: 5', '门禁 9', 'studio-probes', 'report-blocker', 'productCodeDigest', 'preprod_deploy', 'reconcileCircuitBreaker', PLUGIN_SHORT_ID],
    ],
  ]) {
    for (const token of tokens) {
      assert.ok(content.includes(token), `${label} 缺少 ${curVerTag} 必含标识: ${token}`);
    }
  }
});

test('13. 核心 8 大护栏 + 反假绿 3.0 + 全盘体检无损升级器 + 本仓机器人保真门禁', () => {
  const paths = resolveKitPaths({ kitRoot: KIT_ROOT });
  const readPlugin = (rel) => readFileSync(join(paths.srcPluginDir, rel), 'utf8');

  const microkernelCode = [
    'skills/pstack-mode/scripts/studio-engine.mjs',
    'skills/pstack-mode/core/delivery.mjs',
    'skills/pstack-mode/core/qa-auditor.mjs',
    'skills/pstack-mode/core/test-runners.mjs',
    'skills/pstack-mode/core/blocker-circuit.mjs',
    'skills/pstack-mode/core/fingerprint.mjs',
    'skills/pstack-mode/probes/gui-evidence.mjs',
  ]
    .map((rel) => readPlugin(rel))
    .join('\n');
  for (const symbol of [
    'UNIT_ONLY_FAKE_QA_REPORT',
    'CLI_SKIP_FILTER_IN_ACCEPTANCE',
    'VERIFY_CLI_SKIP_FILTER_REJECTED',
    'MISSING_FULL_ACCEPT_ROBOT',
    'DELIVERY_MISSING_FULL_ACCEPT_ROBOT',
    'NO_PASSING_SCREENSHOT_FOUND',
    'SCREENSHOT_DEGENERATE_BLANK_OR_SOLID',
    'RENDERED_TEXT_GARBLED_OR_CORRUPTED',
    'writeStructuredBlockerReport',
    'sweepOrphanProcesses',
    'captureLayeredGitFingerprint',
  ]) {
    assert.ok(microkernelCode.includes(symbol), `微内核缺少 v1.7.0~v2.0.0 核心硬锁标识: ${symbol}`);
  }

  assert.equal(existsSync(join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-probes.mjs')), true, '缺少 02-全局自动化配套层/tools/studio-probes.mjs');
  assert.equal(existsSync(join(paths.srcPluginDir, 'tests', 'v2-autonomy-and-probes.test.mjs')), true, '冻结核心插件缺少 tests/v2-autonomy-and-probes.test.mjs');
  assert.equal(existsSync(join(paths.srcPluginDir, 'tests', 'v2-1-state-machines.test.mjs')), true, '冻结核心插件缺少 tests/v2-1-state-machines.test.mjs');
  assert.equal(existsSync(join(KIT_ROOT, 'scripts', 'audit-projects.mjs')), true, '缺少 scripts/audit-projects.mjs');
  assert.equal(existsSync(join(KIT_ROOT, 'scripts', 'full-accept-robot.mjs')), true, '缺少 scripts/full-accept-robot.mjs');
  const pkg = JSON.parse(readFileSync(join(KIT_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts['verify:accept'], 'node scripts/full-accept-robot.mjs');
  assert.equal(pkg.scripts['audit:projects'], 'node scripts/audit-projects.mjs');
  assert.equal(pkg.scripts['upgrade:projects'], 'node scripts/audit-projects.mjs --upgrade');

  const readme = readFileSync(join(KIT_ROOT, 'README.md'), 'utf8');
  const html = readFileSync(
    join(KIT_ROOT, '04-安装指南与方法论传授手册', '一图看懂-AI大师独立接管体系实战手册.html'),
    'utf8',
  );
  const curVerTag = `v${PLUGIN_VERSION}`;
  for (const [label, content, tokens] of [
    [
      'README.md',
      readme,
      [curVerTag, '反假绿 4.0', 'MISSING_FULL_ACCEPT_ROBOT', 'audit:projects', 'upgrade:projects', 'verify:accept', 'studio-probes', PLUGIN_SHORT_ID],
    ],
    [
      '权威 HTML 手册',
      html,
      [curVerTag, '反假绿 4.0', 'MISSING_FULL_ACCEPT_ROBOT', 'audit:projects', 'upgrade:projects', 'verify:accept', 'studio-probes', PLUGIN_SHORT_ID],
    ],
  ]) {
    for (const token of tokens) {
      assert.ok(content.includes(token), `${label} 缺少 ${curVerTag} 必含标识: ${token}`);
    }
  }
});

test('14. 语音脑暴对齐 + 全自动群聊直播/常驻决策账本 + 宿主 matcher 与双端文档保真门禁', () => {
  const paths = resolveKitPaths({ kitRoot: KIT_ROOT });
  const readPlugin = (rel) => readFileSync(join(paths.srcPluginDir, rel), 'utf8');

  const hooksFragment = JSON.parse(
    readFileSync(join(KIT_ROOT, '02-全局自动化配套层', 'hooks.fragment.json'), 'utf8'),
  );
  const postMatcher = hooksFragment?.['mengren-studio-delivery-gate']?.PostToolUse?.[0]?.matcher || '';
  for (const tool of ['send_message', 'swarm', 'run_workflow', 'schedule']) {
    assert.ok(postMatcher.includes(tool), `hooks.fragment.json PostToolUse matcher 缺少: ${tool}`);
  }

  const universalInstaller = readFileSync(join(KIT_ROOT, 'scripts', 'install-universal.mjs'), 'utf8');
  assert.match(universalInstaller, /matcher:\s*'[^']*SendMessage[^']*'/);

  const pluginAgentsMd = readPlugin('rules/AGENTS.md');
  assert.match(pluginAgentsMd, /语音脑暴先对齐/);
  assert.match(pluginAgentsMd, /严禁另造重复角色/);
  assert.match(pluginAgentsMd, /\.audit\/agent_collab_log\.md/);
  const coreAgentsFirstLine = pluginAgentsMd.split(/\r?\n/)[0].trim();
  assert.ok(coreAgentsFirstLine.includes(`v${PLUGIN_VERSION}`), `核心插件 rules/AGENTS.md 首行须含 v${PLUGIN_VERSION}`);
  for (const expRel of [
    'exports/deepseek-master-studio.md',
    'exports/kimi-master-studio.md',
    'exports/mengren-master-studio-web-prompt.md',
  ]) {
    const expContent = readFileSync(join(KIT_ROOT, expRel), 'utf8');
    assert.ok(
      expContent.includes(`v${PLUGIN_VERSION} 全自动总调度宪章`) && expContent.includes(coreAgentsFirstLine),
      `${expRel} 必须与仓库核心插件 rules/AGENTS.md 首行版本 (${coreAgentsFirstLine}) 一致`,
    );
  }
  assert.match(pluginAgentsMd, /\.audit\/decisions\.tsv/);

  const clarifySkill = readPlugin('skills/pstack-clarify/SKILL.md');
  assert.match(clarifySkill, /语音脑暴快速对齐协议/);
  assert.match(clarifySkill, /Voice Mode/);
  assert.match(clarifySkill, /L0\/L1/);

  const modeSkill = readPlugin('skills/pstack-mode/SKILL.md');
  assert.match(modeSkill, /五岗物理分权/);
  assert.match(modeSkill, /\.audit\/agent_collab_log\.md/);

  const auditLogSkill = readPlugin('skills/pstack-audit-log/SKILL.md');
  assert.match(auditLogSkill, /agent_collab_log\.md/);
  assert.match(auditLogSkill, /decisions\.tsv/);

  const html = readFileSync(
    join(KIT_ROOT, '04-安装指南与方法论传授手册', '一图看懂-AI大师独立接管体系实战手册.html'),
    'utf8',
  );
  const readme = readFileSync(join(KIT_ROOT, 'README.md'), 'utf8');

  assert.match(html, /href="#voice-monitor"/);
  assert.match(html, /id="voice-monitor"/);
  assert.match(html, /id="vm1"/);
  assert.match(html, /id="vm2"/);
  assert.match(html, /copyText\('vm1',\s*this\)/);
  assert.match(html, /copyText\('vm2',\s*this\)/);
  assert.ok(!/<details\b/i.test(html), '严禁出现 <details> 折叠');

  const slashIdx = html.indexOf('id="slash"');
  const voiceIdx = html.indexOf('id="voice-monitor"');
  const promptsIdx = html.indexOf('id="prompts"');
  assert.ok(slashIdx > 0 && voiceIdx > slashIdx && promptsIdx > voiceIdx, '#voice-monitor 必须位于 #slash 之后、#prompts 之前');

  for (const [label, content] of [
    ['README.md', readme],
    ['权威 HTML 手册', html],
  ]) {
    for (const token of [
      'Voice Mode',
      '/agents',
      '/swarm',
      '/teamwork',
      '.audit/agent_collab_log.md',
      '.audit/decisions.tsv',
      'L0/L1',
      PLUGIN_SHORT_ID,
    ]) {
      assert.ok(content.includes(token), `${label} 缺少语音/群聊监工必含标识: ${token}`);
    }
    assert.ok(!/C:\\Users\\Administrator/i.test(content), `${label} 不得含本机绝对路径`);
  }
});

test('15. 跨平台行尾锁定：.gitattributes 兜底 * text=auto eol=lf + *.bat crlf，确保全新 Windows/Linux 克隆 SHA-256 零漂移', () => {
  const gitattrs = readFileSync(join(KIT_ROOT, '.gitattributes'), 'utf8');
  assert.match(gitattrs, /^\*\s+text=auto\s+eol=lf\s*$/m, '.gitattributes 必须以 * text=auto eol=lf 兜底全部非批处理文本文件');
  assert.match(gitattrs, /^\*\.bat\s+text\s+eol=crlf\s*$/m, '.gitattributes 必须锁定 *.bat 为 CRLF');

  let candidateRels = [];
  if (existsSync(join(KIT_ROOT, '.git'))) {
    const lsRes = spawnSync('git', ['-c', 'core.quotepath=false', 'ls-files'], {
      cwd: KIT_ROOT,
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.equal(lsRes.status, 0, lsRes.stderr);
    candidateRels = lsRes.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  } else {
    const sumsPath = join(KIT_ROOT, '05-校验清单与安全声明', 'PACKAGE-SHA256SUMS.txt');
    if (existsSync(sumsPath)) {
      for (const rawLine of readFileSync(sumsPath, 'utf8').split(/\r?\n/)) {
        const m = rawLine.trim().match(/^[0-9a-f]{64}\s+(.+)$/i);
        if (m) candidateRels.push(m[1].trim().replace(/\\/g, '/'));
      }
    }
    assert.ok(candidateRels.length > 0, '非 Git 发布包（Release ZIP）缺少 PACKAGE-SHA256SUMS.txt 校验列表');
  }
  const badCrlf = [];
  for (const rel of candidateRels) {
    if (/\.bat$/i.test(rel)) continue;
    const abs = join(KIT_ROOT, ...rel.split('/'));
    if (!existsSync(abs)) continue;
    if (readFileSync(abs).includes(13)) badCrlf.push(rel);
  }
  assert.deepEqual(badCrlf, [], `非 .bat 受跟踪文件不得包含 CRLF（否则跨机 autocrlf 克隆必炸 PACKAGE-SHA256SUMS）: ${badCrlf.join(', ')}`);
});

test('16. verify-install TAP 失败摘要提取与 C3 尾部报错保真（防止 260 字进度条掩盖真实根因）', async () => {
  const { extractTapFailureDetails, parseNodeTestSummary } = await import('../scripts/verify-install.mjs');
  const { runCaseC3IsolatedInstallVerifyRollback } = await import('../scripts/full-accept-robot.mjs');

  const multiTap = [
    'TAP version 13',
    '# nested log snippet: # tests 1',
    '# tests 1',
    '# pass 1',
    '# Subtest: Outer Suite',
    '    not ok 1 - Fix 2: checkpoint contract',
    '      ---',
    '      duration_ms: 12.3',
    '      failureType: \'testCodeFailure\'',
    '      error: |-',
    '        hook exited 9: C:\\node.exe: bad option: --permission',
    '        code: FAKE_IN_BODY',
    '      code: \'ERR_TEST_FAILURE\'',
    '      ...',
    '    not ok 2 - deep equal blank line & |2- indicator',
    '      ---',
    '      failureType: \'testCodeFailure\'',
    '      error: |2-',
    '        Expected values to be strictly deep-equal:',
    '        ',
    '        + a: 1',
    '        - a: 2',
    '      code: \'ERR_ASSERTION\'',
    '      ...',
    '    1..2',
    'not ok 1 - Outer Suite',
    '  ---',
    '  type: \'suite\'',
    '  failureType: \'subtestsFailed\'',
    '  error: \'2 subtests failed\'',
    '  code: \'ERR_TEST_FAILURE\'',
    '  ...',
    'not ok 2 - Case C',
    'not ok 3 - Case D',
    'not ok 4 - Case E',
    'not ok 5 - Case F (should be capped beyond 5)',
    '# tests 88',
    '# pass 82',
    '# fail 6',
    '# cancelled 0',
    '# skipped 0',
    '# todo 0',
  ].join('\n');

  const summary = parseNodeTestSummary(multiTap);
  assert.deepEqual(summary, { tests: 88, pass: 82, fail: 6, cancelled: 0, skipped: 0, todo: 0 });

  const details = extractTapFailureDetails(multiTap, { maxItems: 5 });
  assert.equal(details.length, 5);
  assert.match(details[0], /Fix 2: checkpoint contract/);
  assert.match(details[0], /bad option: --permission/);
  assert.match(details[0], /code=ERR_TEST_FAILURE/);
  assert.ok(!details[0].includes('code=FAKE_IN_BODY'), `正文内 code 不得覆盖真实 YAML code: ${details[0]}`);
  assert.match(details[1], /Expected values to be strictly deep-equal:/);
  assert.match(details[1], /code=ERR_ASSERTION/, `含空白行的多行 error 不得提前打断 YAML: ${details[1]}`);
  assert.ok(!details.some((d) => d.includes('Outer Suite')), `subtestsFailed 外壳不得挤占叶子失败配额: ${JSON.stringify(details)}`);
  assert.ok(!details.some((d) => d.includes('Case F')));

  const suiteOnlyDetails = extractTapFailureDetails(
    ['not ok 1 - Only Suite', '  ---', "  failureType: 'subtestsFailed'", "  error: '1 subtest failed'", '  ...'].join('\n'),
    { maxItems: 5 },
  );
  assert.equal(suiteOnlyDetails.length, 1);
  assert.match(suiteOnlyDetails[0], /Only Suite => 1 subtest failed/);

  const crashDetails = extractTapFailureDetails('', {
    maxItems: 5,
    spawnError: new Error('spawnSync ETIMEDOUT'),
    signal: 'SIGTERM',
    stderr: 'fatal startup error',
  });
  assert.ok(crashDetails.some((d) => d.includes('ETIMEDOUT')));
  assert.ok(crashDetails.some((d) => d.includes('signal=SIGTERM')));

  const stderrOnlyDetails = extractTapFailureDetails('', { maxItems: 5, stderr: 'SyntaxError: Unexpected token' });
  assert.equal(stderrOnlyDetails.length, 1);
  assert.match(stderrOnlyDetails[0], /SyntaxError/);

  const bannerPrefix = `${'[install 1/5] progress banner line '.repeat(20)}\n`;
  const fakeErrJson = JSON.stringify({
    ok: false,
    error: `INSTALL_FAILED_AND_ROLLED_BACK: POST_INSTALL_VERIFICATION_FAILED:["OFFICIAL_TESTS_FAILED:REAL_TAIL_CAUSE"] | rollback=${'x'.repeat(2200)}`,
    verificationErrors: ['OFFICIAL_TESTS_FAILED:REAL_TAIL_CAUSE'],
  });
  const recorded = [];
  runCaseC3IsolatedInstallVerifyRollback({
    kitRoot: KIT_ROOT,
    execSubprocess: () => ({
      pid: 1234,
      spawned: true,
      command: 'node scripts/install.mjs --home fake',
      status: 1,
      stdout: '',
      stderr: `${bannerPrefix}${fakeErrJson}\n`,
      error: null,
      durationMs: 50,
    }),
    recordCase: (c) => recorded.push(c),
  });
  assert.equal(recorded.length, 1);
  const installAssertion = recorded[0].assertions.find((a) => a.name === 'isolated_install_and_full_verification_ok');
  assert.equal(installAssertion.ok, false);
  assert.match(String(installAssertion.error || ''), /REAL_TAIL_CAUSE/);
  assert.match(String(installAssertion.installError || ''), /REAL_TAIL_CAUSE/);
  assert.deepEqual(installAssertion.verificationErrors, ['OFFICIAL_TESTS_FAILED:REAL_TAIL_CAUSE']);
  assert.ok(installAssertion.stderrTail && installAssertion.stderrTail.length <= 1800);
});
