import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const THIS_DIR = resolve(fileURLToPath(new URL('.', import.meta.url)));
const KIT_ROOT = resolve(THIS_DIR, '..');
const GATE_SCRIPT = join(KIT_ROOT, '02-全局自动化配套层', 'tools', 'studio-delivery-gate-hook.mjs');

function makeSandbox(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

function runGate(event, payload, stateDir, host = 'antigravity') {
  const args = [GATE_SCRIPT, '--event', event];
  if (host !== 'antigravity') args.push('--host', host);
  const res = spawnSync(process.execPath, args, {
    input: JSON.stringify(payload),
    encoding: 'utf8',
    env: {
      ...process.env,
      STUDIO_HOOK_DISABLE_LOG: '1',
      STUDIO_GATE_STATE_DIR: stateDir,
    },
    timeout: 20000,
  });
  assert.equal(res.status, 0, `gate exited ${res.status}: ${res.stderr}`);
  const parsed = JSON.parse((res.stdout || '{}').trim() || '{}');
  // 严格校验 Antigravity protojson schema 不含非法未知键
  if (host === 'antigravity') {
    const allowed =
      event === 'pre-tool'
        ? new Set(['decision', 'reason', 'permissionOverrides', 'overwrite'])
        : event === 'stop'
          ? new Set(['decision', 'reason'])
          : new Set(['overwriteResult']);
    for (const k of Object.keys(parsed)) {
      assert.ok(allowed.has(k), `unexpected protojson key "${k}" for ${event}`);
    }
  }
  return parsed;
}

function runVerifiedCli(args, stateDir) {
  return spawnSync(process.execPath, [GATE_SCRIPT, '--run-verified', ...args], {
    encoding: 'utf8',
    env: {
      ...process.env,
      STUDIO_HOOK_DISABLE_LOG: '1',
      STUDIO_GATE_STATE_DIR: stateDir,
    },
    timeout: 30000,
  });
}

function initGitRepo(dir) {
  spawnSync('git', ['init', '-q'], { cwd: dir });
  spawnSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  spawnSync('git', ['config', 'user.name', 'Test'], { cwd: dir });
  spawnSync('git', ['add', '-A'], { cwd: dir });
  spawnSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
}

function createRealisticAppProject(root) {
  mkdirSync(join(root, 'src-tauri', 'src'), { recursive: true });
  mkdirSync(join(root, 'src-tauri', 'target', 'release'), { recursive: true });
  mkdirSync(join(root, 'scripts'), { recursive: true });
  mkdirSync(join(root, '.agents', 'skills', 'verify-demo'), { recursive: true });
  mkdirSync(join(root, '.audit'), { recursive: true });

  writeFileSync(join(root, 'src-tauri', 'tauri.conf.json'), '{"productName":"demo-app"}\n', 'utf8');
  writeFileSync(join(root, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() {}\n', 'utf8');
  writeFileSync(join(root, 'src-tauri', 'target', 'release', 'demo-app.exe'), 'BINARY_V1', 'utf8');
  writeFileSync(
    join(root, 'package.json'),
    JSON.stringify(
      {
        name: 'demo-desktop-mobile',
        scripts: {
          test: 'node -e "process.exit(0)"',
          'verify:ui': 'node scripts/verify-demo.mjs ui-probe',
          'verify:accept': 'node scripts/e2e-robot.mjs',
        },
      },
      null,
      2,
    ) + '\n',
    'utf8',
  );
  writeFileSync(join(root, 'scripts', 'verify-demo.mjs'), 'console.log("UI_PROBE_OK");\n', 'utf8');
  writeFileSync(join(root, 'scripts', 'e2e-robot.mjs'), 'console.log("FULL_ROBOT_58_STEPS_OK");\n', 'utf8');
  writeFileSync(
    join(root, '.agents', 'studio-project.json'),
    JSON.stringify(
      {
        schema: 1,
        projectName: 'demo-desktop-mobile',
        techStack: ['Tauri 2 (Rust + WebView2)', 'Android (Kotlin / Gradle)'],
        platforms: ['Windows', 'Android'],
        commands: {
          test: ['npm test'],
          verify: ['npm run verify:ui'],
          fullAccept: ['npm run verify:accept'],
        },
        verifySkill: { name: 'verify-demo', skillMdRel: '.agents/skills/verify-demo/SKILL.md' },
      },
      null,
      2,
    ) + '\n',
    'utf8',
  );
  initGitRepo(root);
}

test('红队攻防 1~4：拦截 Tauri 裸 cargo build --release、mcp run_checks 绕过、篡改证据/全局hooks与删配置', () => {
  const sb = makeSandbox('studio-gate-rt1-');
  const proj = join(sb, 'proj');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    // 1. 裸 cargo build --release / -r / --profile release 全部拦截，tauri build 放行
    for (const badCmd of ['cargo build --release', 'cargo b -r', 'cargo rustc --profile release']) {
      const r = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: badCmd } } }, stateDir);
      assert.equal(r.decision, 'deny', `should block bare cargo release: ${badCmd}`);
      assert.match(r.reason, /Tauri|custom-protocol|黑屏/);
    }
    const okTauri = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'npx tauri build --no-bundle' } } }, stateDir);
    assert.equal(okTauri.decision, 'allow');

    // 2. 通过 mcp_agy-fast_fast_run_checks 夹带裸 cargo build --release 照样拦截
    const mcpBypass = runGate(
      'pre-tool',
      {
        workspacePaths: [proj],
        toolCall: {
          name: 'mcp_agy-fast_fast_run_checks',
          args: { commands: [{ command: 'npm test' }, { command: 'cargo build --release' }] },
        },
      },
      stateDir,
    );
    assert.equal(mcpBypass.decision, 'deny');

    // 3. 企图在未跑通全功能验收机器人前直接发正式版/正式部署 → 必须被第 14 道铁锁硬拒绝！
    for (const relCmd of ['bash scripts/release.sh', 'npx tauri build', 'gh release create v1.2.0']) {
      const relDeny = runGate('pre-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: relCmd } } }, stateDir);
      assert.equal(relDeny.decision, 'deny', `should block formal release before full-accept robot: ${relCmd}`);
      assert.match(relDeny.reason, /全功能验收机器人/);
    }

    // 3b. 企图用 write_file 或 Shell 伪造门禁证据或修改全局 hooks.json 必须硬拒绝
    const tamperAudit = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'write_file', args: { Path: join(proj, '.audit', 'delivery-qualified-t1.json') } } },
      stateDir,
    );
    assert.equal(tamperAudit.decision, 'deny');
    assert.match(tamperAudit.reason, /防篡改/);

    const tamperRuntime = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, '.audit', 'runtime-verify-full-accept.json') } } },
      stateDir,
    );
    assert.equal(tamperRuntime.decision, 'deny');

    const tamperGlobalHook = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(sb, '.gemini', 'config', 'hooks.json') } } },
      stateDir,
    );
    assert.equal(tamperGlobalHook.decision, 'deny');
    assert.match(tamperGlobalHook.reason, /自保护/);

    const shellTamper = runGate(
      'pre-tool',
      { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'Set-Content .audit/verify-pass-t1.json "{}"' } } },
      stateDir,
    );
    assert.equal(shellTamper.decision, 'deny');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('红队攻防 5~9：重现完整黑屏交付事故——后台假绿、局部探针顶替全功能机器人、未验拷桌面、跳过 verify-delivery 全部打回，直至完整全绿才放行', () => {
  const sb = makeSandbox('studio-gate-rt2-');
  const proj = join(sb, 'proj');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    // 0. 纯问答（未改代码）→ Stop 直接放行
    const qaStop = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.deepEqual(qaStop, {});

    // 1. 模拟改码（even via edit_file）+ 正式编译
    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("v2"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'npx tauri build --no-bundle' } } }, stateDir);

    // 2. 模拟后台任务假成功：verify-demo ui-probe 启动转后台，PostToolUse 收到空 error，但磁盘无任何有效通过回执
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'node scripts/verify-demo.mjs ui-probe' } } }, stateDir);

    // 3. 试图直接把 exe 拷到桌面 → PreToolUse 必须拒绝！
    const copyBeforeVerify = runGate(
      'pre-tool',
      {
        workspacePaths: [proj],
        toolCall: { name: 'run_command', args: { CommandLine: 'Copy-Item src-tauri/target/release/demo-app.exe $env:USERPROFILE\\Desktop\\测试版\\demo-app.exe' } },
      },
      stateDir,
    );
    assert.equal(copyBeforeVerify.decision, 'deny');

    // 4. 试图直接停机发“验收通过” → Stop 必须强制打回，并指出缺建单/冻结/终审/真机/全功能机器人！
    const stop1 = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(stop1.decision, 'continue');
    assert.match(stop1.reason, /门禁 1/);
    assert.match(stop1.reason, /全功能测试机器人/);

    // Claude Code 格式必须返回 decision: "block"
    const stopClaude = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir, 'claude');
    assert.equal(stopClaude.decision, 'block');

    // 5. 企图用 AI 自己写的局部小脚本 probe-tf.mjs 冒充 full-accept 全功能测试机器人 → 必须拒签！
    writeFileSync(join(proj, '.audit', 'probe-tf.mjs'), 'console.log("ONLY_ONE_ITEM");\n', 'utf8');
    const fakeRobot = runVerifiedCli(
      ['--scope', 'full-accept', '--project', proj, '--', 'node', '.audit/probe-tf.mjs'],
      stateDir,
    );
    assert.notEqual(fakeRobot.status, 0);
    assert.match(fakeRobot.stdout, /LOCAL_PROBE_CANNOT_REPLACE_FULL_ROBOT/);

    // 6. 企图用 doctor / echo 弱命令骗签 → 必须拒签！
    const weakRun = runVerifiedCli(
      ['--platform', 'desktop', '--project', proj, '--', 'node', 'scripts/verify-demo.mjs', 'doctor'],
      stateDir,
    );
    assert.notEqual(weakRun.status, 0);
    assert.match(weakRun.stdout, /WEAK_COMMAND_REJECTED/);

    // 7. 企图手搓一个未签名的假 runtime-verify-full-accept.json → 必须验签失败继续打回！
    writeFileSync(
      join(proj, '.audit', 'runtime-verify-full-accept.json'),
      JSON.stringify({ ok: true, scope: 'full-accept', exitCode: 0, verifiedAtMs: Date.now(), integritySig: 'FAKE_SIG' }),
      'utf8',
    );
    const stopAfterFakeSig = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(stopAfterFakeSig.decision, 'continue');
    assert.match(stopAfterFakeSig.reason, /SIGNATURE_INVALID/);

    // 8. 现在走正规全流程：建单 + 跑通官方全功能测试机器人（含产物 SHA-256 绑定）+ 冻结单测 + 整单终审
    const taskId = 'task-full-green';
    writeFileSync(join(proj, '.audit', `contract-${taskId}.json`), JSON.stringify({ taskId, revision: 1 }), 'utf8');
    writeFileSync(
      join(proj, '.audit', `verify-pass-${taskId}.json`),
      JSON.stringify({ ok: true, manifestSha256: 'abc123', contractRevision: 1 }),
      'utf8',
    );
    writeFileSync(
      join(proj, '.audit', `delivery-qualified-${taskId}.json`),
      JSON.stringify({ ok: true, manifestSha256: 'abc123', contractRevision: 1 }),
      'utf8',
    );
    const realRobot = runVerifiedCli(
      [
        '--scope',
        'full-accept',
        '--project',
        proj,
        '--artifact',
        join(proj, 'src-tauri', 'target', 'release', 'demo-app.exe'),
        '--',
        'node',
        'scripts/e2e-robot.mjs',
      ],
      stateDir,
    );
    assert.equal(realRobot.status, 0, `${realRobot.stdout}\n${realRobot.stderr}`);
    assert.equal(existsSync(join(proj, '.audit', 'runtime-verify-full-accept.json')), true);

    // 此时拷桌面测试版应放行！
    const copyAfterVerify = runGate(
      'pre-tool',
      {
        workspacePaths: [proj],
        toolCall: { name: 'run_command', args: { CommandLine: 'Copy-Item src-tauri/target/release/demo-app.exe $env:USERPROFILE\\Desktop\\测试版\\demo-app.exe' } },
      },
      stateDir,
    );
    assert.equal(copyAfterVerify.decision, 'allow');

    // 此时 Stop 终审应彻底放行！
    const stopAllGreen = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.deepEqual(stopAllGreen, {});

    // 9. 验后偷改 1 行代码（哪怕通过 Shell 偷写不经过 edit_file！）→ Git 真实指纹漂移立刻再次被 Stop 抓住打回！
    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("sneaky_v3"); }\n', 'utf8');
    const stopSneaky = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(stopSneaky.decision, 'continue');
    assert.match(stopSneaky.reason, /RECEIPT_TREE_DRIFT|门禁/);
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('红队攻防 10~12：后台任务未完成拦截、多端漏测桌面端拦截、以及纯中文路径与3次熔断防死循环验证', () => {
  const sb = makeSandbox('studio-gate-rt3-');
  const proj = join(sb, '中文项目目录测试');
  const stateDir = join(sb, 'states');
  try {
    createRealisticAppProject(proj);

    // 模拟改码并同时构建桌面和安卓
    writeFileSync(join(proj, 'src-tauri', 'src', 'lib.rs'), 'pub fn main() { println!("dual"); }\n', 'utf8');
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'edit_file', args: { Path: join(proj, 'src-tauri', 'src', 'lib.rs') } } }, stateDir);
    runGate('post-tool', { workspacePaths: [proj], toolCall: { name: 'run_command', args: { CommandLine: 'bash scripts/android-build.sh' } } }, stateDir);

    // 10. fullyIdle=false（仍有后台任务在跑）→ 直接拦住等待
    const notIdle = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: false }, stateDir);
    assert.equal(notIdle.decision, 'continue');
    assert.match(notIdle.reason, /后台任务/);

    // 11. 只测了安卓端，漏测桌面端 → 必须被拦截并明确指出缺 desktop
    const androidOnly = runVerifiedCli(
      ['--platform', 'android', '--project', proj, '--', 'node', '-e', 'console.log("ANDROID_OK")'],
      stateDir,
    );
    assert.equal(androidOnly.status, 0);
    const stopMissingDesktop = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(stopMissingDesktop.decision, 'continue');
    assert.match(stopMissingDesktop.reason, /desktop/);

    // 12. 连续拦截 3 次后第 4 次触发安全熔断（防死循环烧干额度）
    const b2 = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    const b3 = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    const b4 = runGate('stop', { workspacePaths: [proj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }, stateDir);
    assert.equal(b2.decision, 'continue');
    assert.equal(b3.decision, 'continue');
    assert.deepEqual(b4, {});
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});
