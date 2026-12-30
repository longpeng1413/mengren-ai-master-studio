import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Worker } from 'node:worker_threads';

const __dirname = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = resolve(__dirname, '..');
const PLUGIN_ROOT = join(KIT_ROOT, '01-核心毕业插件', 'mengren-master-studio');
const MODE_ROOT = join(PLUGIN_ROOT, 'skills', 'pstack-mode');
const ENGINE_SCRIPT = join(MODE_ROOT, 'scripts', 'studio-engine.mjs');

const installMod = await import(pathToFileURL(join(KIT_ROOT, 'scripts', 'install.mjs')).href);
const uninstallMod = await import(pathToFileURL(join(KIT_ROOT, 'scripts', 'uninstall.mjs')).href);
const universalMod = await import(pathToFileURL(join(KIT_ROOT, 'scripts', 'install-universal.mjs')).href);
const preflightMod = await import(pathToFileURL(join(KIT_ROOT, 'scripts', 'release-preflight.mjs')).href);
const contractMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'contract.mjs')).href);
const deliveryMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'delivery.mjs')).href);
const testRunnersMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'test-runners.mjs')).href);
const qaMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'qa-auditor.mjs')).href);
const auditSnapMod = await import(pathToFileURL(join(MODE_ROOT, 'core', 'audit-snapshot.mjs')).href);

function writeFile(p, content) {
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, content, 'utf8');
}

function readText(p) {
  return existsSync(p) ? readFileSync(p, 'utf8') : '';
}

function sha256(text) {
  return createHash('sha256').update(text).digest('hex');
}

function runEngine(cwd, args, envExtra = {}) {
  const res = spawnSync(process.execPath, [ENGINE_SCRIPT, ...args], {
    cwd,
    env: { ...process.env, STUDIO_HOOK_DISABLE_LOG: '1', STUDIO_DISABLE_COLLAB_LOG: '1', ...envExtra },
    encoding: 'utf8',
    windowsHide: true,
    timeout: 45_000,
  });
  let parsed = null;
  try {
    parsed = JSON.parse((res.stdout || res.stderr || '').trim());
  } catch {}
  return { status: res.status, stdout: res.stdout || '', stderr: res.stderr || '', parsed };
}

function makeGitProject(sb, name, files = {}) {
  const root = join(sb, name);
  mkdirSync(root, { recursive: true });
  const allFiles = {
    'package.json': '{"name":"demo","type":"module"}\n',
    'src/login.mjs': 'export function login(u, p) { return Boolean(u && p); }\n',
    'README.md': '# demo\n',
    ...files,
  };
  for (const [rel, body] of Object.entries(allFiles)) {
    writeFile(join(root, rel), body);
  }
  execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: root, windowsHide: true });
  execFileSync('git', ['config', 'core.autocrlf', 'false'], { cwd: root, windowsHide: true });
  execFileSync('git', ['add', '-A'], { cwd: root, windowsHide: true });
  execFileSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'init'], {
    cwd: root,
    windowsHide: true,
  });
  return root;
}

test('R01~R04 & R11~R14: 核心与十宿主数据保护、混合钩子、结构校验、Markdown 字节保真、批量原子与范围隔离', async () => {
  const sb = mkdtempSync(join(tmpdir(), 'v304-hosts-'));
  try {
    const hUnowned = join(sb, 'unowned');
    const notePath = join(hUnowned, '.gemini', 'config', 'plugins', 'mengren-master-studio', 'notes.txt');
    const oldToolPath = join(hUnowned, '.gemini', 'config', 'tools', 'studio-probes.mjs');
    writeFile(notePath, 'PERSONAL');
    writeFile(oldToolPath, 'OLD');
    const uRes = uninstallMod.runUninstall({ kitRoot: KIT_ROOT, targetHome: hUnowned });
    assert.equal(uRes.ok, true);
    assert.equal(readText(notePath), 'PERSONAL', 'R01: 未安装状态下卸载严禁删除同名目录私人笔记');
    assert.equal(readText(oldToolPath), 'OLD', 'R01: 未安装状态下卸载严禁删除未登记旧工具');

    const srcSkill = readText(join(PLUGIN_ROOT, 'skills', 'pstack-mode', 'SKILL.md'));
    for (const mode of ['same', 'different', 'edited', 'once', 'twice']) {
      const h = join(sb, `r02-${mode}`);
      const p = join(h, '.codex', 'skills', 'pstack-mode', 'SKILL.md');
      if (!['once', 'twice'].includes(mode)) writeFile(p, mode === 'same' ? srcSkill : 'MY FIRST');
      universalMod.runUniversalInstaller({
        action: 'install',
        target: 'codex',
        mode: 'copy',
        sourceRoot: PLUGIN_ROOT,
        homeDir: h,
      });
      if (['edited', 'once', 'twice'].includes(mode)) writeFile(p, 'MY NEW');
      if (mode === 'twice') {
        universalMod.runUniversalInstaller({
          action: 'install',
          target: 'codex',
          mode: 'copy',
          sourceRoot: PLUGIN_ROOT,
          homeDir: h,
        });
      }
      universalMod.runUniversalInstaller({
        action: 'uninstall',
        target: 'codex',
        mode: 'copy',
        sourceRoot: PLUGIN_ROOT,
        homeDir: h,
      });
      const expected = mode === 'same' ? srcSkill : mode === 'different' ? 'MY FIRST' : 'MY NEW';
      assert.equal(readText(p), expected, `R02(${mode}) 用户技能内容必须完整保留`);
    }

    const hCoreRb = join(sb, 'r03-core-rb');
    universalMod.runUniversalInstaller({
      action: 'install',
      target: 'codex',
      mode: 'copy',
      sourceRoot: PLUGIN_ROOT,
      homeDir: hCoreRb,
    });
    const codexSkill = join(hCoreRb, '.codex', 'skills', 'pstack-mode', 'SKILL.md');
    await installMod.runInstall({
      kitRoot: KIT_ROOT,
      targetHome: hCoreRb,
      coreOnly: true,
      syncMultiAi: false,
      skipTests: true,
    });
    uninstallMod.runUninstall({ kitRoot: KIT_ROOT, targetHome: hCoreRb, restoreBackup: true });
    assert.equal(readText(codexSkill), srcSkill, 'R03: 核心回滚不得误删先前独立安装的 Codex 技能');

    const hReinst = join(sb, 'r04-reinst');
    await installMod.runInstall({
      kitRoot: KIT_ROOT,
      targetHome: hReinst,
      coreOnly: true,
      syncMultiAi: false,
      skipTests: true,
    });
    const statePath = join(hReinst, '.gemini', 'antigravity', 'studio-portable-install.json');
    const hooksPath = join(hReinst, '.gemini', 'config', 'hooks.json');
    const prevStateText = readText(statePath);
    assert.ok(prevStateText.length > 0);
    writeFile(hooksPath, '{ incomplete');
    await assert.rejects(
      () =>
        installMod.runInstall({
          kitRoot: KIT_ROOT,
          targetHome: hReinst,
          coreOnly: true,
          syncMultiAi: false,
          skipTests: true,
        }),
      /EXISTING_HOOKS_JSON_INVALID/,
    );
    assert.equal(readText(hooksPath), '{ incomplete');
    assert.equal(readText(statePath), prevStateText, 'R04: 重装失败后原安装状态文件必须完整恢复');

    for (const [target, rel] of [
      ['cursor', '.cursor/rules/mengren-master-studio.mdc'],
      ['trae', '.trae/rules/mengren-master-studio.md'],
      ['workbuddy', '.workbuddy-ai/rules/mengren-master-studio.md'],
      ['antigravity', '.gemini/config/plugins/mengren-master-studio/notes.txt'],
    ]) {
      const h = join(sb, `r11-${target}`);
      const f = join(h, rel);
      writeFile(f, 'USER_ORIGINAL');
      universalMod.runUniversalInstaller({
        action: 'install',
        target,
        mode: 'copy',
        sourceRoot: PLUGIN_ROOT,
        homeDir: h,
      });
      assert.equal(readText(f), 'USER_ORIGINAL', `R11(${target}) 安装不得覆盖已有用户文件`);
      universalMod.runUniversalInstaller({
        action: 'uninstall',
        target,
        mode: 'copy',
        sourceRoot: PLUGIN_ROOT,
        homeDir: h,
      });
      assert.equal(readText(f), 'USER_ORIGINAL', `R11(${target}) 卸载不得丢失已有用户文件`);
    }

    const hAgLink = join(sb, 'r11-ag-link');
    const agLinkTarget = join(hAgLink, '.gemini', 'config', 'plugins', 'mengren-master-studio');
    universalMod.runUniversalInstaller({
      action: 'install',
      target: 'antigravity',
      mode: 'link',
      sourceRoot: PLUGIN_ROOT,
      homeDir: hAgLink,
    });
    assert.equal(existsSync(agLinkTarget), true, 'R11(antigravity link) 应成功创建链接或目录');
    const agLinkUn = universalMod.runUniversalInstaller({
      action: 'uninstall',
      target: 'antigravity',
      mode: 'link',
      sourceRoot: PLUGIN_ROOT,
      homeDir: hAgLink,
    });
    assert.equal(agLinkUn.results[0].action, 'uninstalled', 'R11(antigravity link) 卸载链接不得误判为 in-place 跳过');
    assert.equal(existsSync(agLinkTarget), false, 'R11(antigravity link) 卸载后链接应已清理');
    assert.equal(existsSync(join(PLUGIN_ROOT, 'plugin.json')), true, 'R11(antigravity link) 卸载绝不得伤及源码原件');

    const hMix = join(sb, 'r12-mix');
    universalMod.runUniversalInstaller({
      action: 'install',
      target: 'claude',
      mode: 'copy',
      sourceRoot: PLUGIN_ROOT,
      homeDir: hMix,
    });
    const claudeSettingsPath = join(hMix, '.claude', 'settings.json');
    const settingsDoc = JSON.parse(readText(claudeSettingsPath));
    settingsDoc.hooks.PreToolUse[0].hooks.push({ type: 'command', command: 'node my-personal-tool.js' });
    writeFile(claudeSettingsPath, JSON.stringify(settingsDoc));
    universalMod.runUniversalInstaller({
      action: 'install',
      target: 'claude',
      mode: 'copy',
      sourceRoot: PLUGIN_ROOT,
      homeDir: hMix,
    });
    assert.ok(readText(claudeSettingsPath).includes('my-personal-tool.js'), 'R12: 重装不得删除同组用户个人钩子命令');
    universalMod.runUniversalInstaller({
      action: 'uninstall',
      target: 'claude',
      mode: 'copy',
      sourceRoot: PLUGIN_ROOT,
      homeDir: hMix,
    });
    assert.ok(readText(claudeSettingsPath).includes('my-personal-tool.js'), 'R12: 卸载不得删除同组用户个人钩子命令');

    for (const target of ['claude', 'cursor']) {
      const hShape = join(sb, `r12-shape-${target}`);
      const cfgPath = join(hShape, target === 'claude' ? '.claude/settings.json' : '.cursor/hooks.json');
      const raw = '{"hooks":["keep-user-value"],"custom":true}';
      writeFile(cfgPath, raw);
      assert.throws(() =>
        universalMod.runUniversalInstaller({
          action: 'install',
          target,
          mode: 'copy',
          sourceRoot: PLUGIN_ROOT,
          homeDir: hShape,
        }),
      );
      assert.equal(readText(cfgPath), raw, `R12(${target}) 结构非法时严禁篡改原配置`);
      const st = universalMod.runUniversalInstaller({
        action: 'status',
        target,
        sourceRoot: PLUGIN_ROOT,
        homeDir: hShape,
      }).results[0];
      assert.equal(st.installed, false);
    }

    const hMd = join(sb, 'r12-md');
    const mdPath = join(hMd, '.codex', 'AGENTS.md');
    const mdOrig = '    preserve leading spaces\r\n\r\nsecond line  \r\n';
    writeFile(mdPath, mdOrig);
    universalMod.runUniversalInstaller({
      action: 'install',
      target: 'codex',
      mode: 'copy',
      sourceRoot: PLUGIN_ROOT,
      homeDir: hMd,
    });
    universalMod.runUniversalInstaller({
      action: 'uninstall',
      target: 'codex',
      mode: 'copy',
      sourceRoot: PLUGIN_ROOT,
      homeDir: hMd,
    });
    assert.equal(readText(mdPath), mdOrig, 'R12: Markdown 受管块之外的缩进空格、尾空格与 CRLF 必须逐字节保留');

    const hBatch = join(sb, 'r13-batch');
    writeFile(join(hBatch, '.cursor', 'hooks.json'), '{ incomplete');
    assert.throws(() =>
      universalMod.runUniversalInstaller({
        action: 'install',
        target: 'codex,cursor',
        mode: 'copy',
        sourceRoot: PLUGIN_ROOT,
        homeDir: hBatch,
      }),
    );
    assert.equal(
      existsSync(join(hBatch, '.codex', 'skills', 'pstack-mode', 'SKILL.md')),
      false,
      'R13: 批量预检失败不得留下第一个宿主的半套安装',
    );

    const hCopilot = join(sb, 'r13-copilot');
    const projCopilot = join(hCopilot, 'my-proj');
    mkdirSync(projCopilot, { recursive: true });
    universalMod.runUniversalInstaller({
      action: 'install',
      target: 'copilot',
      mode: 'copy',
      sourceRoot: PLUGIN_ROOT,
      homeDir: hCopilot,
      projectDir: projCopilot,
    });
    assert.equal(
      existsSync(join(hCopilot, '.copilot', 'skills', 'pstack-mode', 'SKILL.md')),
      false,
      'R13: Copilot 项目级安装不得向全局 ~/.copilot 扩散写入',
    );

    const hLater = join(sb, 'r14-later');
    const hLaterHooks = join(hLater, '.gemini', 'config', 'hooks.json');
    writeFile(hLaterHooks, '{"custom":"FIRST"}');
    const instA = await installMod.runInstall({
      kitRoot: KIT_ROOT,
      targetHome: hLater,
      coreOnly: true,
      syncMultiAi: false,
      skipTests: true,
    });
    const instB = await installMod.runInstall({
      kitRoot: KIT_ROOT,
      targetHome: hLater,
      coreOnly: true,
      syncMultiAi: false,
      skipTests: true,
    });
    assert.notEqual(instA.backupDir, instB.backupDir, 'R14: 连续快速重装必须产生唯一事务备份目录');
    const editedHooks = JSON.parse(readText(hLaterHooks));
    editedHooks.newUserValue = 'second';
    writeFile(hLaterHooks, JSON.stringify(editedHooks));
    const laterNote = join(hLater, '.gemini', 'config', 'plugins', 'mengren-master-studio', 'notes.txt');
    writeFile(laterNote, 'notes');
    uninstallMod.runUninstall({ kitRoot: KIT_ROOT, targetHome: hLater, restoreBackup: true });
    assert.ok(readText(hLaterHooks).includes('second'), 'R14: 回滚必须保留安装后用户新增 hooks 字段');
    assert.equal(readText(laterNote), 'notes', 'R14: 回滚必须保留安装后用户在插件目录新增的笔记');
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('R05 & R15~R19: 读写意图分层路由、旧授权防重放、历史值恢复、检查点路径规范、合取回执对账与并发租约分片', async () => {
  const sb = mkdtempSync(join(tmpdir(), 'v304-state-'));
  try {
    const casesR05 = [
      ['你再看一下，复审一下，看看还有没有别的问题了。', true],
      ['未经我同意，不允许对仓库做任何改动。请列出修复步骤。', true],
      ['只作评估，严禁改动任何文件。', true],
      ['仅做审计，不准对文件作任何更改。', true],
      ['只改说明文档，不要改业务代码。', false],
      ['先读一下代码，然后修复按钮错误。', false],
    ];
    casesR05.forEach(([msg, expectedRo], idx) => {
      const ws = makeGitProject(sb, `r05-${idx}`);
      const res = runEngine(ws, ['intake', '--project', ws, '--task-id', `t${idx}`, msg]);
      assert.equal(res.status, 0, res.stderr);
      assert.equal(res.parsed?.contract?.readOnly, expectedRo, `R05(${idx}): ${msg}`);
      assert.equal(existsSync(join(ws, '.audit')), !expectedRo, `R05(${idx}) .audit 目录副作用校验`);
    });

    const wsAmend = makeGitProject(sb, 'r15-amend');
    const c1 = runEngine(wsAmend, [
      'intake',
      '--project',
      wsAmend,
      '--task-id',
      'same',
      '--read-only',
      '--request',
      '实现 upload',
    ]);
    assert.equal(c1.status, 0);
    assert.equal(c1.parsed.contract.readOnly, true);
    const grant = () =>
      runEngine(wsAmend, [
        'intake',
        '--project',
        wsAmend,
        '--task-id',
        'same',
        '--amend',
        '--writable',
        '--event-id',
        'allow-1',
        '--request',
        '授权实现 upload',
      ]);
    const g1 = grant();
    assert.equal(g1.parsed.contract.revision, 2);
    assert.equal(g1.parsed.contract.readOnly, false);
    const g2 = grant();
    assert.equal(g2.parsed.contract.revision, 2, 'R15: 重复授权事件不得递增 revision');
    const rev = runEngine(wsAmend, [
      'intake',
      '--project',
      wsAmend,
      '--task-id',
      'same',
      '--amend',
      '--event-id',
      'revoke-1',
      '--request',
      '只读核对代码，禁止修改',
    ]);
    assert.equal(rev.parsed.contract.readOnly, true);
    const replay = grant();
    assert.equal(replay.parsed.contract.readOnly, true, 'R15: 撤回写权限后重放旧授权事件绝不得恢复写权限');
    assert.equal(replay.parsed.contract.revision, rev.parsed.contract.revision);

    const conflictFlag = runEngine(wsAmend, [
      'intake',
      '--project',
      wsAmend,
      '--task-id',
      'same',
      '--amend',
      '--read-only',
      '--writable',
      '--request',
      '冲突标志',
    ]);
    assert.notEqual(conflictFlag.status, 0, 'R15: --amend 同时传 --read-only 和 --writable 必须报错');

    const missingAmend = runEngine(wsAmend, [
      'intake',
      '--project',
      wsAmend,
      '--task-id',
      'nonexistent-task',
      '--amend',
      '--request',
      '不应自动建单',
    ]);
    assert.notEqual(missingAmend.status, 0, 'R16: --amend 指向不存在的任务必须报错');

    const r16a = runEngine(wsAmend, [
      'intake',
      '--project',
      wsAmend,
      '--task-id',
      'hist',
      '--event-id',
      'e1',
      '--request',
      '实现 upload 文件上传，最大 5MB',
    ]);
    const r16b = runEngine(wsAmend, [
      'intake',
      '--project',
      wsAmend,
      '--task-id',
      'hist',
      '--amend',
      '--event-id',
      'e2',
      '--request',
      '实现 upload 文件上传，最大 3MB',
    ]);
    const r16c = runEngine(wsAmend, [
      'intake',
      '--project',
      wsAmend,
      '--task-id',
      'hist',
      '--amend',
      '--event-id',
      'e3',
      '--request',
      '实现 upload 文件上传，最大 5MB',
    ]);
    const r16d = runEngine(wsAmend, [
      'intake',
      '--project',
      wsAmend,
      '--task-id',
      'hist',
      '--amend',
      '--event-id',
      'e4',
      '--request',
      '实现 upload 文件上传，最大 3MB',
    ]);
    assert.deepEqual(
      [
        r16a.parsed.contract.revision,
        r16b.parsed.contract.revision,
        r16c.parsed.contract.revision,
        r16d.parsed.contract.revision,
      ],
      [1, 2, 3, 4],
      'R16: 需求 5MB->3MB->5MB->3MB 必须推进修订号 1->2->3->4',
    );
    const idConflict = runEngine(wsAmend, [
      'intake',
      '--project',
      wsAmend,
      '--task-id',
      'hist',
      '--amend',
      '--event-id',
      'e2',
      '--request',
      '实现 upload 文件上传，最大 2MB',
    ]);
    assert.notEqual(idConflict.status, 0, 'R16: 同 eventId 改不同内容必须报冲突');

    for (const variant of ['./src/login.mjs', 'src/../src/login.mjs', 'SRC/Login.mjs', 'src/missing.mjs']) {
      const wsD = makeGitProject(sb, `r17-${sha256(variant).slice(0, 8)}`);
      const coord = join(sb, `coord-${sha256(variant).slice(0, 8)}`);
      const { lease } = contractMod.acquireStudioLease({ coordDir: coord, resource: 'r', owner: 'A' });
      contractMod.saveStudioCheckpoint({
        projectDir: wsD,
        coordDir: coord,
        resource: 'r',
        lease,
        taskId: 't1',
        phase: 'completed',
        verified: [{ id: 'v1', files: [variant] }],
        pendingEffects: [],
        nextStep: '',
      });
      if (variant !== 'src/missing.mjs') writeFile(join(wsD, 'src/login.mjs'), 'export const login = () => false;\n');
      contractMod.releaseStudioLease({
        coordDir: coord,
        resource: 'r',
        token: lease.token,
        generation: lease.generation,
      });
      const res = contractMod.resumeStudioCheckpoint({
        projectDir: wsD,
        coordDir: coord,
        resource: 'r',
        newOwner: 'B',
        capabilities: { canWrite: true, canExec: true },
      });
      assert.notEqual(res.mode, 'already_completed', `R17(${variant}) 源码变动或文件缺失不得判 already_completed`);
    }

    const wsE = makeGitProject(sb, 'r18-eff');
    writeFile(join(wsE, 'out.txt'), 'OK rule10');
    writeFile(join(wsE, 'B.txt'), 'different');
    const outSha = sha256('OK rule10');
    const checkEffect = (tag, recObj, effs, writeRec = true) => {
      const coord = join(sb, `r18-coord-${tag}`);
      const recPath = join(wsE, `res-${tag}.json`);
      if (writeRec) writeFile(recPath, JSON.stringify(recObj));
      const { lease } = contractMod.acquireStudioLease({ coordDir: coord, resource: tag, owner: 'A' });
      contractMod.saveStudioCheckpoint({
        projectDir: wsE,
        coordDir: coord,
        resource: tag,
        lease,
        taskId: 'rule10',
        phase: 'completed',
        verified: [{ id: 'v1', files: ['src/login.mjs'] }],
        pendingEffects: effs.map((e) => (e.receiptPath ? { ...e, receiptPath: `res-${tag}.json` } : e)),
        nextStep: '',
      });
      contractMod.releaseStudioLease({
        coordDir: coord,
        resource: tag,
        token: lease.token,
        generation: lease.generation,
      });
      const r = contractMod.resumeStudioCheckpoint({
        projectDir: wsE,
        coordDir: coord,
        resource: tag,
        newOwner: 'B',
        capabilities: { canWrite: true, canExec: true },
      });
      return !r.requiresEffectReconciliation && r.reconciledEffects.length === effs.length;
    };
    assert.equal(
      checkEffect('good', { taskId: 'rule10', ok: true, targetPath: 'out.txt', targetSha256: outSha }, [
        { targetPath: 'out.txt', receiptPath: 'x', state: 'IN_FLIGHT', expectedSha256: outSha },
      ]),
      true,
    );
    assert.equal(
      checkEffect('receiptFail', { taskId: 'rule10', ok: false, targetPath: 'out.txt', targetSha256: outSha }, [
        { targetPath: 'out.txt', receiptPath: 'x', state: 'IN_FLIGHT', expectedSha256: outSha },
      ]),
      false,
    );
    assert.equal(
      checkEffect(
        'missingReq',
        null,
        [{ targetPath: 'out.txt', receiptPath: 'x', state: 'IN_FLIGHT', expectedSha256: outSha }],
        false,
      ),
      false,
    );
    assert.equal(
      checkEffect('badShaFmt', { taskId: 'rule10', ok: true, targetPath: 'out.txt', targetSha256: outSha }, [
        { targetPath: 'out.txt', receiptPath: 'x', state: 'IN_FLIGHT', expectedSha256: 'incomplete' },
      ]),
      false,
    );
    assert.equal(
      checkEffect('twoEffects', { taskId: 'rule10', ok: true, targetPath: 'out.txt' }, [
        { targetPath: 'out.txt', receiptPath: 'x', state: 'IN_FLIGHT', expectedSha256: outSha },
        { targetPath: 'B.txt', receiptPath: 'x', state: 'UNKNOWN' },
      ]),
      false,
    );

    const coordPar = join(sb, 'r19-par');
    const baseHref = pathToFileURL(join(MODE_ROOT, 'core', 'contract.mjs')).href;
    const sab = new SharedArrayBuffer(8);
    const view = new Int32Array(sab);
    const targets = Array.from({ length: 8 }, (_, i) => `mod-${i}`);
    const workers = targets.map(
      (resource, idx) =>
        new Worker(
          `const { workerData: t, parentPort } = require('node:worker_threads');
           (async () => {
             const c = await import(t.baseHref);
             const v = new Int32Array(t.sab);
             Atomics.add(v, 0, 1); Atomics.wait(v, 1, 0, 15000);
             const r = c.acquireStudioLease({ resource: t.resource, owner: 'W' + t.idx, coordDir: t.coordPar });
             parentPort.postMessage(r);
           })();`,
          { eval: true, workerData: { baseHref, coordPar, resource, idx, sab } },
        ),
    );
    const outs = workers.map((w) => new Promise((ok, no) => (w.once('message', ok), w.once('error', no))));
    while (Atomics.load(view, 0) !== targets.length) await new Promise((r) => setTimeout(r, 5));
    Atomics.store(view, 1, 1);
    Atomics.notify(view, 1);
    const leased = await Promise.all(outs);
    assert.equal(leased.filter((x) => x.acquired).length, 8, 'R19: 8 个独立资源并发申请必须全部获批');
    for (const item of leased) {
      assert.equal(
        contractMod.assertStudioFencing({
          coordDir: coordPar,
          resource: item.lease.resource,
          token: item.lease.token,
          generation: item.lease.generation,
        }),
        true,
        `R19: 并发独立资源 ${item.lease.resource} Fencing 必须有效`,
      );
    }
  } finally {
    rmSync(sb, { recursive: true, force: true });
  }
});

test('R06~R10 & R20~R24: QA 一致性全检、需求全称不变量、CI 重叠/截断/拆组、工作区未追踪与 GC 日志计划', () => {
  const sb = mkdtempSync(join(tmpdir(), 'v304-qa-biz-gc-'));
  try {
    const wsQa = join(sb, 'qa');
    mkdirSync(join(wsQa, '.audit', 'evidence'), { recursive: true });
    const now = Date.now();
    const mkDoc = () => ({
      schema: 1,
      startedAt: new Date(now - 500).toISOString(),
      finishedAt: new Date(now).toISOString(),
      ok: true,
      status: 'PASS',
      verdict: 'PASS',
      platform: 'desktop',
      scope: 'full-accept',
      exitCode: 0,
      passed: 1,
      failed: 0,
      command: 'node scripts/full-accept-robot.mjs',
      runtimeEvidence: { processLaunched: true, cliInvocations: 1, realSubprocessesExecuted: 1 },
      cases: [{ id: 'c1', status: 'PASS', ok: true, durationMs: 12, observed: '14', expected: '14' }],
      anomalies: [],
    });
    const runQa = (name, mut) => {
      const d = mkDoc();
      mut(d);
      const p = join(wsQa, '.audit', 'evidence', `${name}.json`);
      writeFile(p, JSON.stringify(d));
      return qaMod.auditQaReport(wsQa, p, { targetPlatform: 'desktop' });
    };
    assert.equal(runQa('ok', () => {}).ok, true);
    assert.equal(
      runQa('deep-order', (d) =>
        Object.assign(d.cases[0], { expected: { a: 1, b: 2 }, observed: { b: 2, a: 1 }, operator: 'deepStrictEqual' }),
      ).ok,
      true,
      'R08: 普通对象键序不同不得误拒',
    );
    assert.equal(
      runQa('plain-mismatch', (d) => {
        d.cases[0].expected = '15';
      }).ok,
      false,
      'R08: 无 operator 时 expected!=observed 必须拒绝',
    );
    assert.equal(
      runQa('child-verdict', (d) => {
        d.cases[0].verdict = 'FAIL';
      }).ok,
      false,
      'R06: status=PASS 且 verdict=FAIL 必须拒绝',
    );
    assert.equal(
      runQa('child-result', (d) => {
        d.cases[0].result = 'FAIL';
      }).ok,
      false,
      'R06: status=PASS 且 result=FAIL 必须拒绝',
    );
    assert.equal(
      runQa('child-cancelled', (d) => {
        d.cases[0].status = 'CANCELLED';
      }).ok,
      false,
      'R06: CANCELLED 必须拒绝',
    );
    assert.equal(
      runQa('child-errors', (d) => {
        d.cases[0].errors = ['boom'];
      }).ok,
      false,
      'R06: errors 数组非空必须拒绝',
    );
    assert.equal(
      runQa('assertions-obj', (d) => {
        d.cases[0].assertions = { t: { status: 'FAIL', ok: false } };
      }).ok,
      false,
      'R06: 对象映射 assertions 失败必须拒绝',
    );
    assert.equal(
      runQa('null-cases', (d) => {
        d.cases = [null];
      }).ok,
      false,
      'R07: cases=[null] 必须拒绝',
    );
    assert.equal(
      runQa('empty-obj-case', (d) => {
        d.cases = [{}];
      }).ok,
      false,
      'R07: cases=[{}] 必须拒绝',
    );
    assert.equal(
      runQa('wrong-totals', (d) => {
        d.passed = 9;
      }).ok,
      false,
      'R07: passed 汇总不符必须拒绝',
    );
    assert.equal(
      runQa('counted-skip', (d) => {
        d.skipped = 1;
      }).ok,
      false,
      'R07: skipped>0 必须拒绝',
    );
    assert.equal(
      runQa('child-time-inv', (d) => {
        d.cases[0].startedAt = d.finishedAt;
        d.cases[0].finishedAt = new Date(now - 20000).toISOString();
      }).ok,
      false,
      'R07: 子用例时间倒置必须拒绝',
    );

    const checkBiz = (id, req, fn, params, expr, testBody) => {
      const ws = makeGitProject(sb, `biz-${id}`, {
        [`src/${fn}.mjs`]: `export function ${fn}(${params}) { return ${expr}; }\n`,
        'tests/t.test.mjs': `import test from 'node:test'; import assert from 'node:assert/strict'; import { ${fn} } from '../src/${fn}.mjs'; test('${id}', () => { ${testBody} });\n`,
      });
      contractMod.generateOnePageContract({ projectDir: ws, taskId: id, plainRequest: req, platforms: ['cli'] });
      const fv = testRunnersMod.freezeAndVerifyCandidate({
        projectDir: ws,
        taskId: id,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', '--test-reporter=tap', 'tests/t.test.mjs'],
      });
      assert.equal(fv.ok, true);
      return deliveryMod.evaluateTaskDelivery({ projectDir: ws, taskId: id, requireFullAcceptRobot: false }).ok;
    };
    assert.equal(
      checkBiz(
        'dup-bad',
        '实现 unique 数组去重，保留全部不同的元素',
        'unique',
        'a',
        '[a[0]]',
        'assert.deepEqual(unique([1,1,2]),[1]);',
      ),
      false,
    );
    assert.equal(
      checkBiz(
        'dup-clean-bad',
        '实现 unique 数组去重',
        'unique',
        'a',
        'a.length===2?[]:[...new Set(a)]',
        'assert.deepEqual(unique([1,1,2]),[1,2]); assert.deepEqual(unique([1,2]),[]);',
      ),
      false,
    );
    assert.equal(
      checkBiz(
        'dup-good',
        '实现 unique 数组去重',
        'unique',
        'a',
        '[...new Set(a)]',
        'assert.deepEqual(unique([1,1,2]),[1,2]); assert.deepEqual(unique([1,2]),[1,2]);',
      ),
      true,
    );
    assert.equal(
      checkBiz('sum-bad', '实现 sum 函数，返回两个数字相加的和', 'sum', 'a,b', 'a-b', 'assert.equal(sum(7,3),4);'),
      false,
    );
    assert.equal(
      checkBiz('sum-good', '实现 sum 函数，返回两个数字相加的和', 'sum', 'a,b', 'a+b', 'assert.equal(sum(7,3),10);'),
      true,
    );
    assert.equal(
      checkBiz('sq-bad', '实现 square 函数，返回输入数字的平方', 'square', 'n', 'n+n', 'assert.equal(square(3),6);'),
      false,
    );
    assert.equal(
      checkBiz('sq-good', '实现 square 函数，返回输入数字的平方', 'square', 'n', 'n*n', 'assert.equal(square(3),9);'),
      true,
    );
    assert.equal(
      checkBiz(
        'disc-exact-bad',
        '实现 discount 价格打八折，结果精确到分',
        'discount',
        'p',
        'p*0.8+0.5',
        'assert.equal(discount(100),80.5);',
      ),
      false,
    );
    assert.equal(
      checkBiz(
        'disc-mixed-bad',
        '实现 discount 价格打八折',
        'discount',
        'p',
        'p===100?80:p',
        'assert.equal(discount(100),80); assert.equal(discount(200),200);',
      ),
      false,
    );
    assert.equal(
      checkBiz(
        'disc-zero-bad',
        '实现 discount 价格打八折',
        'discount',
        'p',
        'p===0?7:p*0.8',
        'assert.equal(discount(100),80); assert.equal(discount(0),7);',
      ),
      false,
    );
    assert.equal(
      checkBiz(
        'age-bad',
        '实现 isAdult 函数，年龄至少 18 岁返回 true，否则返回 false',
        'isAdult',
        'age',
        'age===18',
        'assert.equal(isAdult(17),false); assert.equal(isAdult(18),true); assert.equal(isAdult(19),false);',
      ),
      false,
    );
    assert.equal(
      checkBiz(
        'age-good',
        '实现 isAdult 函数，年龄至少 18 岁返回 true，否则返回 false',
        'isAdult',
        'age',
        'age>=18',
        'assert.equal(isAdult(17),false); assert.equal(isAdult(18),true); assert.equal(isAdult(19),true);',
      ),
      true,
    );
    assert.equal(
      checkBiz(
        'range-bad',
        '实现 upload 上传，文件大小在 1MB 到 5MB（含边界）才允许',
        'upload',
        's',
        's<=5',
        'assert.equal(upload(1),true); assert.equal(upload(5),true); assert.equal(upload(6),false); assert.equal(upload(0),true);',
      ),
      false,
    );
    assert.equal(
      checkBiz(
        'range-good',
        '实现 upload 上传，文件大小在 1MB 到 5MB（含边界）才允许',
        'upload',
        's',
        's>=1&&s<=5',
        'assert.equal(upload(1),true); assert.equal(upload(5),true); assert.equal(upload(6),false); assert.equal(upload(0),false);',
      ),
      true,
    );

    const wsGit = makeGitProject(sb, 'r20-git', { '.gitignore': 'dist/\n' });
    writeFile(join(wsGit, 'src/new-mod.mjs'), 'export const n = 1;\n');
    const pfDirty = preflightMod.runReleasePreflight({ projectDir: wsGit, branch: 'main' });
    assert.ok(
      pfDirty.releaseEligibility.blockingReasons.includes('LOCAL_UNCOMMITTED_CHANGES'),
      'R20: 新增未追踪源码必须标脏',
    );

    const sha = 'a'.repeat(40);
    const day = '2026-12-24T00:';
    const baseEval = (overrides = {}) =>
      preflightMod.evaluateReleasePreflight({
        repoInfo: { owner: 'demo', repo: 'local' },
        branch: 'main',
        expectedBranch: 'main',
        targetTagRef: 'refs/tags/v3.0.4',
        requiredChecks: ['verify (24)'],
        allowedAppIds: [15368],
        targetCommitSha: sha,
        workingTreeClean: true,
        repoPermResp: { ok: true, data: { permissions: { admin: false } } },
        protectionResp: {
          ok: true,
          data: {
            required_status_checks: { checks: [{ context: 'verify (24)', app_id: 15368 }] },
            enforce_admins: { enabled: true },
            allow_force_pushes: { enabled: false },
          },
        },
        tagRulesetResp: {
          ok: true,
          data: [
            {
              id: 1,
              target: 'tag',
              enforcement: 'active',
              conditions: { ref_name: { include: ['refs/tags/v*'], exclude: [] } },
              rules: [{ type: 'deletion' }],
            },
            {
              id: 2,
              target: 'tag',
              enforcement: 'active',
              conditions: { ref_name: { include: ['refs/tags/v*'], exclude: [] } },
              rules: [{ type: 'update' }, { type: 'non_fast_forward' }],
            },
          ],
        },
        commitCheckRunsResp: {
          ok: true,
          data: {
            total_count: 1,
            check_runs: [
              {
                id: 20,
                name: 'verify (24)',
                app: { id: 15368 },
                head_sha: sha,
                status: 'completed',
                conclusion: 'success',
                started_at: `${day}01:00Z`,
                completed_at: `${day}10:00Z`,
              },
            ],
          },
        },
        ...overrides,
      });
    assert.equal(baseEval().releaseEligibility.releasable, true, 'R21: 拆组 active tag ruleset 合并覆盖应允许发布');
    assert.equal(
      baseEval({ workingTreeClean: null }).releaseEligibility.releasable,
      false,
      'R21: workingTreeClean=null 必须阻断',
    );
    assert.equal(
      baseEval({
        commitCheckRunsResp: {
          ok: true,
          data: {
            total_count: 1,
            check_runs: [
              {
                id: 20,
                name: 'verify (24)',
                app: { id: 15368 },
                status: 'completed',
                conclusion: 'success',
                started_at: `${day}01:00Z`,
                completed_at: `${day}10:00Z`,
              },
            ],
          },
        },
      }).releaseEligibility.releasable,
      false,
      'R21: 缺少 head_sha 的 check_run 必须拒放',
    );
    assert.equal(
      baseEval({
        commitCheckRunsResp: {
          ok: true,
          data: {
            total_count: 2,
            check_runs: [
              {
                id: 20,
                name: 'verify (24)',
                app: { id: 15368 },
                head_sha: sha,
                status: 'completed',
                conclusion: 'success',
                started_at: `${day}01:00Z`,
                completed_at: `${day}10:00Z`,
              },
              {
                id: 45,
                name: 'verify (24)',
                app: { id: 15368 },
                head_sha: sha,
                status: 'queued',
                conclusion: null,
                started_at: null,
                completed_at: null,
              },
            ],
          },
        },
      }).releaseEligibility.releasable,
      false,
      'R21: 存在最新排队中运行（无时间戳但更大 id）必须阻断',
    );
    assert.equal(
      baseEval({
        commitCheckRunsResp: {
          ok: true,
          data: {
            total_count: 2,
            check_runs: [
              {
                id: 20,
                name: 'verify (24)',
                app: { id: 15368 },
                head_sha: sha,
                status: 'completed',
                conclusion: 'failure',
                started_at: `${day}01:00Z`,
                completed_at: `${day}10:00Z`,
              },
              {
                id: 40,
                name: 'verify (24)',
                app: { id: 15368 },
                head_sha: sha,
                status: 'completed',
                conclusion: 'success',
                started_at: `${day}06:00Z`,
                completed_at: `${day}08:00Z`,
              },
            ],
          },
        },
      }).releaseEligibility.releasable,
      true,
      'R21: 后启动先结束的成功尝试应覆盖早启动晚结束的旧失败',
    );
    assert.equal(
      baseEval({
        commitCheckRunsResp: {
          ok: true,
          data: {
            total_count: 2,
            check_runs: [
              {
                id: 20,
                name: 'verify (24)',
                app: { id: 15368 },
                head_sha: sha,
                status: 'completed',
                conclusion: 'success',
                started_at: `${day}01:00Z`,
                completed_at: `${day}10:00Z`,
              },
              {
                id: 40,
                name: 'verify (24)',
                app: { id: 15368 },
                head_sha: sha,
                status: 'completed',
                conclusion: 'failure',
                started_at: `${day}06:00Z`,
                completed_at: `${day}08:00Z`,
              },
            ],
          },
        },
      }).releaseEligibility.releasable,
      false,
      'R21: 后启动先结束的失败尝试必须覆盖早启动晚结束的旧绿',
    );
    assert.equal(
      baseEval({
        commitCheckRunsResp: {
          ok: true,
          data: {
            total_count: 50,
            check_runs: [
              {
                id: 20,
                name: 'verify (24)',
                app: { id: 15368 },
                head_sha: sha,
                status: 'completed',
                conclusion: 'success',
                started_at: `${day}01:00Z`,
                completed_at: `${day}10:00Z`,
              },
            ],
          },
        },
      }).releaseEligibility.releasable,
      false,
      'R21: 分页截断 total_count > check_runs.length 必须阻断',
    );
    const pagedOk = preflightMod.fetchAllCommitCheckRuns('demo/local', sha, sb, (ep) =>
      /[?&]page=1$/.test(ep)
        ? { ok: true, data: { total_count: 2, check_runs: [{ id: 1, name: 'other' }] } }
        : { ok: true, data: { total_count: 2, check_runs: [{ id: 2, name: 'verify (24)' }] } },
    );
    assert.equal(pagedOk.data.check_runs.length, 2, 'R21: check-runs 分页采集应自动拼接后续页');
    const pagedBroken = preflightMod.fetchAllCommitCheckRuns('demo/local', sha, sb, (ep) =>
      /[?&]page=1$/.test(ep)
        ? { ok: true, data: { total_count: 150, check_runs: [{ id: 1, name: 'verify (24)' }] } }
        : { ok: false, error: 'NETWORK_ERR' },
    );
    assert.equal(pagedBroken.data.total_count, 150, 'R21: 后续分页失败应保留真实 total_count 以触发截断拦阻');
    assert.equal(pagedBroken.data.check_runs.length, 1);

    const wsGc = makeGitProject(sb, 'r23-gc');
    const oldAge = Date.now() / 1000 - 15 * 86400;
    for (let i = 0; i < 3; i++) {
      const c = contractMod.generateOnePageContract({
        projectDir: wsGc,
        taskId: `open-${i}`,
        plainRequest: '实现导出功能',
      });
      utimesSync(c.jsonPath, oldAge + i, oldAge + i);
      utimesSync(c.mdPath, oldAge + i, oldAge + i);
    }
    writeFile(join(wsGc, '.audit/evidence/impartial-review.md'), 'keep me');
    writeFile(join(wsGc, '.audit/evidence/partial-result.json'), 'drop me');
    writeFile(join(wsGc, '.audit/agent_collab_log.md'), `${'large'.repeat(22000)}\n`);
    writeFile(join(wsGc, '.audit/user-notes.md'), 'X'.repeat(560000));
    auditSnapMod.recordTrustedProtectedSnapshot(wsGc);
    const dryGc = auditSnapMod.runAuditGarbageCollection({ workspaceDir: wsGc, dryRun: true });
    const realGc = auditSnapMod.runAuditGarbageCollection({ workspaceDir: wsGc, dryRun: false });
    assert.ok(contractMod.findExistingContract(wsGc, 'open-0'), 'R23: 未完成旧合同不得按年龄删除');
    assert.equal(
      existsSync(join(wsGc, '.audit/evidence/impartial-review.md')),
      true,
      'R23: impartial-review.md 不得被 partial 子串误删',
    );
    assert.equal(
      existsSync(join(wsGc, '.audit/evidence/partial-result.json')),
      false,
      'R23: partial-result.json 应被清理',
    );
    assert.deepEqual(dryGc.trimmed, realGc.trimmed, 'R24: dryRun 与真实执行日志裁剪计划必须完全一致');
    assert.equal(Boolean(dryGc.budgetExceededProtected), true, 'R24: dryRun 必须同样准确回报受保护预算超限');
    assert.equal(Boolean(realGc.budgetExceededProtected), true);
    assert.ok(
      readText(join(wsGc, '.audit/agent_collab_log.md')).trim().length > 0,
      'R24: 超长单行裁剪后必须保留有效内容',
    );
  } finally {
    rmSync(sb, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

test('F01~F11 (04243ce6d0e7 独立复审永久红队回归): 重装保用户/残缺标记/宿主事务/外来链接/健康自检/语义路由/文档写范围/报告一致与全样本业务不变量', async () => {
  const sb = mkdtempSync(join(tmpdir(), 'v304-f01-f11-'));
  try {
    const hF01 = join(sb, 'home-f01');
    const coreOpts = { kitRoot: KIT_ROOT, targetHome: hF01, coreOnly: true, syncMultiAi: false, skipTests: true };
    const cfgDir = join(hF01, '.gemini', 'config');
    const pDir = join(cfgDir, 'plugins', 'mengren-master-studio');
    const noteF = join(pDir, 'local-notes.txt');
    const userSkillF = join(pDir, 'skills', 'pstack-mode', 'SKILL.md');
    const userToolF = join(cfgDir, 'tools', 'studio-probes.mjs');
    await installMod.runInstall(coreOpts);
    writeFile(noteF, 'my notes');
    writeFile(userSkillF, 'my customized skill');
    writeFile(userToolF, 'custom probes');
    const reInst = await installMod.runInstall(coreOpts);
    assert.equal(readText(noteF), 'my notes', 'F01: 重装必须原地保留用户新增文件');
    assert.equal(readText(userSkillF), 'my customized skill', 'F01: 重装必须原地保留手改技能');
    assert.equal(readText(userToolF), 'custom probes', 'F01: 重装必须原地保留手改工具');
    assert.ok(
      readdirSync(reInst.backupDir, { recursive: true }).some((k) => String(k).endsWith('local-notes.txt')),
      'F01: 本次备份必须保留用户文件副本',
    );
    for (let i = 0; i < 3; i++) await installMod.runInstall(coreOpts);
    assert.equal(readText(noteF), 'my notes', 'F01: 连续升级超过轮转窗口后用户文件仍须存在');
    const rbDefault = uninstallMod.runUninstall({ kitRoot: KIT_ROOT, targetHome: hF01, restoreBackup: true });
    assert.equal(rbDefault.ok, true);
    assert.equal(readText(noteF), 'my notes', 'F01: 默认回滚首备必须保护用户新增文件');
    assert.equal(readText(userSkillF), 'my customized skill', 'F01: 默认回滚首备必须保护手改技能');
    assert.equal(readText(userToolF), 'custom probes', 'F01: 默认回滚首备必须保护手改工具');

    for (const [tag, body] of [
      ['unfinished', 'A\n<!-- MENGREN-MASTER-STUDIO:START -->\nMY IMPORTANT RULES\n'],
      ['onlyend', 'A\n<!-- MENGREN-MASTER-STUDIO:END -->\nB'],
      ['reversed', 'A\n<!-- MENGREN-MASTER-STUDIO:END -->\nMID\n<!-- MENGREN-MASTER-STUDIO:START -->\nB'],
    ]) {
      const hMd = join(sb, `home-f02-${tag}`);
      const mdPath = join(hMd, '.codex', 'AGENTS.md');
      writeFile(mdPath, body);
      assert.throws(() =>
        universalMod.runUniversalInstaller({
          mode: 'copy',
          sourceRoot: PLUGIN_ROOT,
          homeDir: hMd,
          action: 'install',
          target: 'codex',
        }),
      );
      assert.equal(readText(mdPath), body, `F02(${tag}): 残缺/异常标记不得修改原字节`);
      universalMod.runUniversalInstaller({
        mode: 'copy',
        sourceRoot: PLUGIN_ROOT,
        homeDir: hMd,
        action: 'uninstall',
        target: 'codex',
      });
      assert.equal(readText(mdPath), body, `F02(${tag}): 卸载残缺标记不得误删正文`);
    }
    const hRt = join(sb, 'home-f02-roundtrip');
    const rtPath = join(hRt, '.codex', 'AGENTS.md');
    const rtOrig = 'USER_LINE_1\r\nUSER_LINE_2';
    writeFile(rtPath, rtOrig);
    for (let i = 0; i < 3; i++) {
      universalMod.runUniversalInstaller({
        mode: 'copy',
        sourceRoot: PLUGIN_ROOT,
        homeDir: hRt,
        action: 'install',
        target: 'codex',
      });
      universalMod.runUniversalInstaller({
        mode: 'copy',
        sourceRoot: PLUGIN_ROOT,
        homeDir: hRt,
        action: 'uninstall',
        target: 'codex',
      });
      assert.equal(readText(rtPath), rtOrig, `F02: 第 ${i + 1} 次混合换行安装卸载往返必须还原原字节`);
    }

    const hF08 = join(sb, 'home-f08');
    universalMod.runUniversalInstaller({
      mode: 'copy',
      sourceRoot: PLUGIN_ROOT,
      homeDir: hF08,
      action: 'install',
      target: 'kimi',
    });
    const kimiSkill = join(hF08, '.kimi', 'skills', 'pstack-mode', 'SKILL.md');
    unlinkSync(kimiSkill);
    mkdirSync(join(hF08, '.codex', 'AGENTS.md'), { recursive: true });
    assert.throws(() =>
      universalMod.runUniversalInstaller({
        mode: 'copy',
        sourceRoot: PLUGIN_ROOT,
        homeDir: hF08,
        action: 'install',
        target: 'kimi,codex',
      }),
    );
    assert.equal(existsSync(kimiSkill), false, 'F08: 失败事务必须还原既存宿主 Kimi 到调用前状态');
    assert.equal(
      existsSync(join(hF08, '.codex', 'skills', 'pstack-mode', 'SKILL.md')),
      false,
      'F08: 失败宿主 Codex 不得残留半套技能',
    );

    for (const mode of ['copy', 'link']) {
      const hF09 = join(sb, `home-f09-${mode}`);
      const extDir = join(hF09, 'user-skills');
      const linkDir = join(hF09, '.codex', 'skills', 'pstack-mode');
      writeFile(join(extDir, 'SKILL.md'), 'OWN');
      mkdirSync(join(hF09, '.codex', 'skills'), { recursive: true });
      symlinkSync(extDir, linkDir, process.platform === 'win32' ? 'junction' : 'dir');
      assert.throws(() =>
        universalMod.runUniversalInstaller({
          mode,
          sourceRoot: PLUGIN_ROOT,
          homeDir: hF09,
          action: 'install',
          target: 'codex',
        }),
      );
      assert.equal(lstatSync(linkDir).isSymbolicLink(), true, `F09(${mode}): 安装冲突后外来链接必须原地保留`);
      universalMod.runUniversalInstaller({
        mode,
        sourceRoot: PLUGIN_ROOT,
        homeDir: hF09,
        action: 'uninstall',
        target: 'codex',
      });
      assert.equal(lstatSync(linkDir).isSymbolicLink(), true, `F09(${mode}): 卸载不得移除外来链接`);
      assert.equal(readText(join(extDir, 'SKILL.md')), 'OWN');
    }

    for (const modRel of ['core/qa-auditor.mjs', 'core/fs-safety.mjs', 'core/contract.mjs', 'hooks/gate-entry.mjs']) {
      const hF10 = join(sb, `home-f10-${modRel.replace(/[/.]/g, '-')}`);
      universalMod.runUniversalInstaller({
        mode: 'copy',
        sourceRoot: PLUGIN_ROOT,
        homeDir: hF10,
        action: 'install',
        target: 'codex',
      });
      const targetMod = join(hF10, '.codex', 'skills', 'pstack-mode', ...modRel.split('/'));
      renameSync(targetMod, `${targetMod}.bak`);
      const st = universalMod.runUniversalInstaller({
        mode: 'copy',
        sourceRoot: PLUGIN_ROOT,
        homeDir: hF10,
        action: 'status',
        target: 'codex',
      }).results[0];
      assert.equal(st.engineRunnable, false, `F10: 缺少 ${modRel} 时 engineRunnable 必须为 false`);
      assert.equal(st.installed, false, `F10: 缺少 ${modRel} 时 installed 必须为 false`);
    }

    const intentCases = [
      ['上次让你修复登录，现在只核对修复结果，等我确认后再施工。', true],
      ['检查一下升级后是否解决了问题。', true],
      ['我已经修复了这个问题，帮忙检查一下。', true],
      ['复审一下他新增的功能，告诉我是否值得发布。', true],
      ['仅提供优化建议，勿改源文件。', true],
      ['只读检查，给出修复建议。', true],
      ['此次只做审查，待我批准后才能修改。', true],
      ['Review the fix and tell me if it is ready to ship.', true],
      ['请做代码评审，然后直接修复问题。', false],
      ['仅修改 README.md，禁止改动代码。', false],
    ];
    for (const [idx, [msg, expectedRo]] of intentCases.entries()) {
      const wsI = makeGitProject(sb, `f04-${idx}`);
      const r = runEngine(wsI, ['intake', '--project', wsI, '--task-id', `t${idx}`, '--request', msg]);
      assert.equal(r.status, 0);
      assert.equal(r.parsed?.contract?.readOnly, expectedRo, `F04[${idx}] readOnly mismatch: ${msg}`);
      assert.equal(existsSync(join(wsI, '.audit')), !expectedRo, `F04[${idx}] .audit existence mismatch: ${msg}`);
    }

    const checkScopePair = (id, req, mutateCode) => {
      const ws = makeGitProject(sb, `f03-${id}`, {
        'src/login.mjs': 'export function login() { return true; }\n',
        'src/square.mjs': 'export function square(n) { return n * n; }\n',
        'tests/t.test.mjs':
          "import test from 'node:test'; import assert from 'node:assert/strict'; import { square } from '../src/square.mjs'; test('sq', () => { assert.equal(square(3), 9); });\n",
      });
      contractMod.generateOnePageContract({ projectDir: ws, taskId: id, plainRequest: req, platforms: ['cli'] });
      writeFile(join(ws, 'README.md'), 'updated square docs');
      if (mutateCode) writeFile(join(ws, 'src/login.mjs'), 'export function login() { return false; }\n');
      const fv = testRunnersMod.freezeAndVerifyCandidate({
        projectDir: ws,
        taskId: id,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', '--test-reporter=tap', 'tests/t.test.mjs'],
      });
      assert.equal(fv.ok, true);
      return deliveryMod.evaluateTaskDelivery({ projectDir: ws, taskId: id, requireFullAcceptRobot: false });
    };
    assert.equal(checkScopePair('docs-good', '只改说明文档，不要改业务代码。', false).ok, true, 'F03: 只改文档应放行');
    assert.equal(
      checkScopePair('docs-bad', '只改说明文档，不要改业务代码。', true).code,
      'DELIVERY_WRITE_SCOPE_VIOLATION',
      'F03: 顺带改代码必拒',
    );
    assert.equal(
      checkScopePair('readme-good', '仅修改 README.md，禁止改动代码。补充 square 示例，返回输入数字的平方', false).ok,
      true,
      'F03: 禁止改动代码不得被误推为返回 false',
    );
    assert.equal(
      checkScopePair('readme-bad', '仅修改 README.md，禁止改动代码。补充 square 示例，返回输入数字的平方', true).code,
      'DELIVERY_WRITE_SCOPE_VIOLATION',
    );

    const wsQa = makeGitProject(sb, 'f05-f06-f11-qa');
    const now = Date.now();
    const auditMut = (name, mutate) => {
      const doc = {
        schema: 1,
        startedAt: new Date(now - 1000).toISOString(),
        finishedAt: new Date(now).toISOString(),
        ok: true,
        status: 'PASS',
        verdict: 'PASS',
        platform: 'cli',
        scope: 'full-accept',
        exitCode: 0,
        passed: 1,
        failed: 0,
        command: 'node scripts/full-accept-robot.mjs',
        runtimeEvidence: { processLaunched: true, cliInvocations: 1, realSubprocessesExecuted: 1 },
        cases: [
          { id: 'c1', name: 'cli', status: 'PASS', ok: true, durationMs: 10, observed: 4, expected: 10, operator: '<' },
        ],
        anomalies: [],
      };
      mutate(doc);
      const rp = join(wsQa, '.audit', 'evidence', `qa-f-${name}.json`);
      writeFile(rp, JSON.stringify(doc));
      return qaMod.auditQaReport(wsQa, rp, { targetPlatform: 'cli' });
    };
    assert.equal(auditMut('ctrl', () => {}).ok, true, 'F06 正例 4 < 10 应通过');
    assert.equal(
      auditMut('root-cancel', (d) => {
        d.verdict = 'CANCELLED';
      }).ok,
      false,
      'F05: verdict=CANCELLED 矛盾必拒',
    );
    assert.equal(
      auditMut('root-result', (d) => {
        d.result = 'FAIL';
      }).ok,
      false,
      'F05: result=FAIL 矛盾必拒',
    );
    assert.equal(
      auditMut('root-success', (d) => {
        d.success = false;
      }).ok,
      false,
      'F05: success=false 矛盾必拒',
    );
    assert.equal(
      auditMut('child-running', (d) => {
        d.cases[0].status = 'RUNNING';
      }).ok,
      false,
      'F05: RUNNING 非终态必拒',
    );
    assert.equal(
      auditMut('miss-obs', (d) => {
        delete d.cases[0].observed;
        delete d.cases[0].operator;
      }).ok,
      false,
      'F06: 缺 observed 必拒',
    );
    assert.equal(
      auditMut('type-cmp', (d) => {
        d.cases[0].observed = '40';
      }).ok,
      false,
      'F06: 字符串与数字不等比较必拒',
    );
    assert.equal(
      auditMut('bad-op', (d) => {
        d.cases[0].operator = 'lessThan';
      }).ok,
      false,
      'F06: 未支持 operator 必拒',
    );
    assert.equal(
      auditMut('str-fail', (d) => {
        d.failed = '2';
      }).ok,
      false,
      'F11: 字符串 failed 必拒',
    );
    assert.equal(
      auditMut('str-pass', (d) => {
        d.passed = '8';
      }).ok,
      false,
      'F11: 字符串 passed 必拒',
    );
    assert.equal(
      auditMut('neg-fail', (d) => {
        d.failed = -1;
      }).ok,
      false,
      'F11: 负数 failed 必拒',
    );
    assert.equal(
      auditMut('str-exit', (d) => {
        d.cases[0].exitCode = '2';
      }).ok,
      false,
      'F11: 字符串 exitCode 必拒',
    );
    assert.equal(
      auditMut('child-anom', (d) => {
        d.cases[0].anomalies = [{ severity: 'error', message: 'boom' }];
      }).ok,
      false,
      'F11: 子项 error 异常必拒',
    );
    assert.equal(
      auditMut('empty-step', (d) => {
        d.cases[0].steps = [{}];
      }).ok,
      false,
      'F11: 空 steps 子项必拒',
    );
    assert.equal(
      auditMut('cross-lvl', (d) => {
        d.passed = 1;
        d.total = 2;
        d.cases[0].steps = [
          { id: 's1', status: 'PASS' },
          { id: 's2', status: 'PASS' },
        ];
      }).ok,
      false,
      'F11: 顶层 passed 与叶子 total 混层拼凑必拒',
    );

    const runBizF07 = (id, req, fn, params, expr, testBody) => {
      const ws = makeGitProject(sb, `f07-${id}`, {
        [`src/${fn}.mjs`]: `export function ${fn}(${params}) { return ${expr}; }\n`,
        'tests/t.test.mjs': `import test from 'node:test'; import assert from 'node:assert/strict'; import { ${fn} } from '../src/${fn}.mjs'; test('${id}', () => { ${testBody} });\n`,
      });
      contractMod.generateOnePageContract({ projectDir: ws, taskId: id, plainRequest: req, platforms: ['cli'] });
      const fv = testRunnersMod.freezeAndVerifyCandidate({
        projectDir: ws,
        taskId: id,
        verifyCmd: process.execPath,
        verifyArgs: ['--test', '--test-reporter=tap', 'tests/t.test.mjs'],
      });
      assert.equal(fv.ok, true);
      return deliveryMod.evaluateTaskDelivery({ projectDir: ws, taskId: id, requireFullAcceptRobot: false }).ok;
    };
    assert.equal(
      runBizF07(
        'sort-single-bad',
        '实现 sortAsc 数字升序排序',
        'sortAsc',
        'a',
        'a.length===1?[]:a.sort((x,y)=>x-y)',
        'assert.deepEqual(sortAsc([3,1,2]),[1,2,3]); assert.deepEqual(sortAsc([5]),[]);',
      ),
      false,
    );
    assert.equal(
      runBizF07(
        'sort-empty-bad',
        '实现 sortAsc 数字升序排序',
        'sortAsc',
        'a',
        'a.length===0?[7]:a.sort((x,y)=>x-y)',
        'assert.deepEqual(sortAsc([3,1,2]),[1,2,3]); assert.deepEqual(sortAsc([]),[7]);',
      ),
      false,
    );
    assert.equal(
      runBizF07(
        'uniq-ord-bad',
        '实现 unique 数组去重并保留原顺序',
        'unique',
        'a',
        '[...new Set(a)].reverse()',
        'assert.deepEqual(unique([1,1,2]),[2,1]);',
      ),
      false,
    );
    assert.equal(
      runBizF07(
        'uniq-ord-good',
        '实现 unique 数组去重并保留原顺序',
        'unique',
        'a',
        '[...new Set(a)]',
        'assert.deepEqual(unique([1,1,2]),[1,2]);',
      ),
      true,
    );
    assert.equal(
      runBizF07(
        'sq-type-bad',
        '实现 square 函数，返回输入数字的平方',
        'square',
        'n',
        'n===5?false:n*n',
        'assert.equal(square(3),9); assert.deepEqual(square(5),false);',
      ),
      false,
    );
    assert.equal(
      runBizF07(
        'disc-type-bad',
        '实现 discount 价格打八折',
        'discount',
        'p',
        'p===25?false:p*0.8',
        'assert.equal(discount(100),80); assert.deepEqual(discount(25),false);',
      ),
      false,
    );
    assert.equal(
      runBizF07(
        'always-t-bad',
        '实现 enabled 函数，无论输入多少都返回 true',
        'enabled',
        'n',
        'n===1',
        'assert.equal(enabled(1),true); assert.equal(enabled(2),false);',
      ),
      false,
    );
    assert.equal(
      runBizF07(
        'sub-bad',
        '实现 subtract 函数，返回第一个数减去第二个数',
        'subtract',
        'a,b',
        'b-a',
        'assert.equal(subtract(5,2),-3);',
      ),
      false,
    );
    assert.equal(
      runBizF07(
        'sub-good',
        '实现 subtract 函数，返回第一个数减去第二个数',
        'subtract',
        'a,b',
        'a-b',
        'assert.equal(subtract(5,2),3);',
      ),
      true,
    );
    assert.equal(
      runBizF07(
        'even-0-bad',
        '实现 isEven 判断偶数，奇数返回 false，偶数返回 true',
        'isEven',
        'n',
        'n>0&&n%2===0',
        'assert.equal(isEven(2),true); assert.equal(isEven(3),false); assert.equal(isEven(0),false);',
      ),
      false,
    );
    assert.equal(
      runBizF07(
        'even-0-good',
        '实现 isEven 判断偶数，奇数返回 false，偶数返回 true',
        'isEven',
        'n',
        'n%2===0',
        'assert.equal(isEven(2),true); assert.equal(isEven(3),false); assert.equal(isEven(0),true);',
      ),
      true,
    );
  } finally {
    rmSync(sb, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});
