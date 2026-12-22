import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  EXPECTED_ENGINE_SHA,
  EXPECTED_TREE_SHA,
  resolveKitPaths,
  verifySourcePlugin,
} from '../scripts/lib/kit-utils.mjs';

const THIS_DIR = resolve(fileURLToPath(import.meta.url), '..');
const KIT_ROOT = resolve(THIS_DIR, '..');
const INSTALL_SCRIPT = join(KIT_ROOT, 'scripts', 'install.mjs');
const VERIFY_SCRIPT = join(KIT_ROOT, 'scripts', 'verify-install.mjs');
const UNINSTALL_SCRIPT = join(KIT_ROOT, 'scripts', 'uninstall.mjs');
const BATCH_SCRIPT = join(KIT_ROOT, 'scripts', 'bootstrap-batch.mjs');

function walkAllFiles(dir, base = dir, out = []) {
  for (const ent of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (ent.name === '.git' || ent.name === '.audit' || ent.name === 'node_modules') continue;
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

test('1. 核心插件源件 28 文件纯 LF 与整树指纹 c58860d78a25 逐字节一致', () => {
  const paths = resolveKitPaths({ kitRoot: KIT_ROOT });
  const res = verifySourcePlugin(paths);
  assert.equal(res.ok, true);
  assert.equal(res.fileCount, 28);
  assert.equal(res.pluginTreeSha256, EXPECTED_TREE_SHA);
  assert.equal(res.engineSha256, EXPECTED_ENGINE_SHA);
});

test('2. 开源公开仓隐私脱敏、.gitattributes 纯LF锁与离线手册检查', () => {
  const files = walkAllFiles(KIT_ROOT);
  const sensitivePatterns = [
    { name: 'WINDOWS_ADMIN_PATH', re: /C:\\Users\\Administrator/i },
    { name: 'PRIVATE_PROJECTS', re: /猛人看盘|猛人输入法|猛人学习|猛人快传|猛人灵修|喜悦之道|峰级线/i },
    { name: 'PRIVATE_DIR', re: /mengren[\\/]private/i },
    { name: 'PRIVATE_DRIVES', re: /[DE]:\\(?:猛人|mengren-|交易指标)/i },
    { name: 'SECRET_TOKEN', re: /\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{30,})\b/ },
    { name: 'PERSONAL_EMAIL', re: /[a-zA-Z0-9._%+-]+@(?:qq|163|126|gmail|outlook|hotmail)\.com/i },
  ];

  const violations = [];
  for (const rel of files) {
    if (rel.startsWith('01-核心毕业插件-c58860d78a25/')) continue;
    if (rel === 'scripts/lib/kit-utils.mjs' || rel === 'tests/portable-kit.test.mjs') continue;
    const text = readFileSync(join(KIT_ROOT, rel), 'utf8');
    for (const pat of sensitivePatterns) {
      if (pat.re.test(text)) violations.push(`${rel}:${pat.name}`);
    }
  }
  assert.deepEqual(violations, [], `发现未脱敏或隐私泄露: ${violations.join(', ')}`);

  const gitattrs = readFileSync(join(KIT_ROOT, '.gitattributes'), 'utf8');
  assert.ok(gitattrs.includes('01-核心毕业插件-c58860d78a25/** text eol=lf'));

  for (const bat of ['一键安装.bat', '一键同步全部AI软件.bat', '一键更新并重装.bat', '一键检查环境.bat', '一键卸载与回滚.bat']) {
    const buf = readFileSync(join(KIT_ROOT, bat));
    assert.ok(buf.length > 100, `${bat} 不应为空`);
    assert.ok(!(buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf), `${bat} 不应含 UTF-8 BOM`);
    assert.ok(buf.toString('utf8').includes('chcp 65001'), `${bat} 必须设置 UTF-8 代码页`);
  }

  const html = readFileSync(
    join(KIT_ROOT, '04-安装指南与方法论传授手册', '一图看懂-AI大师独立接管体系实战手册.html'),
    'utf8',
  );
  assert.ok(html.includes('<!DOCTYPE html>') && html.includes('copyText('));
  assert.ok(!/<(?:script|link)[^>]*(?:src|href)=["']https?:\/\//i.test(html));
});

test('3. 模拟全新跨用户名电脑完整安装、路径适配、33项回归口径、断点钩子与干净卸载', () => {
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
    assert.equal(instJson.verification.checks.globalAutomationAndCheckpoints.ok, true);

    const standaloneVerify = runNode(VERIFY_SCRIPT, ['--target-home', aliceHome, '--skip-tests']);
    assert.equal(standaloneVerify.status, 0, standaloneVerify.stderr);

    const uninst = runNode(UNINSTALL_SCRIPT, ['--target-home', aliceHome]);
    assert.equal(uninst.status, 0, uninst.stderr);
    assert.equal(existsSync(join(aliceHome, '.gemini', 'config', 'plugins', 'mengren-master-studio')), false);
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

    const inst = runNode(INSTALL_SCRIPT, ['--target-home', bobHome, '--with-recommended-rules', '--skip-tests', '--yes']);
    assert.equal(inst.status, 0, `${inst.stdout}\n${inst.stderr}`);
    assert.equal(readFileSync(join(bobCfg, 'GEMINI.md'), 'utf8'), customGemini);
    const mergedHooks = JSON.parse(readFileSync(join(bobCfg, 'hooks.json'), 'utf8'));
    assert.ok(mergedHooks['bob-hook'] && mergedHooks['mengren-studio-session-context']);

    const rb = runNode(UNINSTALL_SCRIPT, ['--target-home', bobHome, '--restore-backup']);
    assert.equal(rb.status, 0, `${rb.stdout}\n${rb.stderr}`);
    assert.equal(readFileSync(join(bobCfg, 'plugins', 'mengren-master-studio', 'old.txt'), 'utf8'), 'OLD\n');
    assert.deepEqual(JSON.parse(readFileSync(join(bobCfg, 'hooks.json'), 'utf8')), customHooks);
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

test('7. v1.2.0 五大吸收升级条款与 HTML 手册步骤打勾清单准确描述回归检查', () => {
  const paths = resolveKitPaths({ kitRoot: KIT_ROOT });
  const readPlugin = (rel) => readFileSync(join(paths.srcPluginDir, rel), 'utf8');

  assert.equal(JSON.parse(readPlugin('plugin.json')).version, '1.3.0');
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
  assert.match(html, /v1\.3\.0/);
  assert.match(html, /c58860d78a25/);
  assert.match(html, /<link rel="icon" type="image\/png" href="data:image\/png;base64,/);
  assert.match(html, /<img class="brand-logo" src="data:image\/png;base64,/);
  assert.ok(!html.includes('👑 AI 大师一站式手册'));

  const logoSvg = readPlugin('assets/logo.svg');
  assert.match(logoSvg, /<image href="data:image\/png;base64,/);
  assert.ok(!logoSvg.includes('M68 156 L80 94'));
  assert.match(html, /15 大一键复制派活口令库/);
  assert.match(html, /id="p12"/);
  assert.match(html, /id="p13"/);
  assert.match(html, /id="p14"/);
  assert.match(html, /id="p15"/);
  assert.match(html, /一键同步全部AI软件\.bat/);
  const readme = readFileSync(join(KIT_ROOT, 'README.md'), 'utf8');
  assert.match(readme, /v1\.3\.0 新增 5 大能力后，使用方式有变化吗/);
});
