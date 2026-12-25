import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import {
  acquireStudioLease,
  amendOnePageContract,
  assertStudioFencing,
  auditOrBootstrapVerifySkill,
  backfillStudioLesson,
  checkCommentHygiene,
  detectImpactedPlatforms,
  evaluateTaskDelivery,
  freezeAndVerifyCandidate,
  generateOnePageContract,
  releaseStudioLease,
  resumeStudioCheckpoint,
  runAutonomousTaskCycle,
  saveStudioCheckpoint,
  selectPlaybookRoute,
  syncProjectRegressionGate,
  verifyFrozenCandidateUnchanged,
} from '../skills/pstack-mode/scripts/studio-engine.mjs';

const PLUGIN_ROOT = resolve(import.meta.dirname, '..');
const ENGINE_SCRIPT = join(PLUGIN_ROOT, 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs');
const EVIDENCE_OUT = process.env.STUDIO_E2E_DRILL_EVIDENCE_OUT || join(tmpdir(), 'mengren-master-studio-drill', 'global-plugin-g1-g3-drill.json');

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
  try { json = JSON.parse(raw); } catch {}
  return { status: res.status, stdout: res.stdout, stderr: res.stderr, json };
}

describe('全局研发插件 mengren-master-studio (G-1 ~ G-3) 全量补审返工与双进程独立实测', () => {
  it('项 1：只读审计路由、多平台识别、源码零修改核验，以及全部 6 个真实 CLI 入口（缺参拒、合法落地）', () => {
    const pluginJson = JSON.parse(readFileSync(join(PLUGIN_ROOT, 'plugin.json'), 'utf8'));
    assert.equal(pluginJson.name, 'mengren-master-studio');
    assert.ok(existsSync(join(PLUGIN_ROOT, 'hooks', 'hooks.json')));
    assert.ok(existsSync(join(PLUGIN_ROOT, 'rules', 'AGENTS.md')));
    assert.equal(readdirSync(join(PLUGIN_ROOT, 'agents')).filter((f) => f.endsWith('.md')).length, 4);
    assert.equal(readdirSync(join(PLUGIN_ROOT, 'skills')).length, 12);

    const rulesMd = readFileSync(join(PLUGIN_ROOT, 'rules', 'AGENTS.md'), 'utf8');
    const modeMd = readFileSync(join(PLUGIN_ROOT, 'skills', 'pstack-mode', 'SKILL.md'), 'utf8');
    assert.doesNotMatch(`${rulesMd}\n${modeMd}`, /BTCUSDT|openAlgoOrders|reverseOrder|-2013|51603/);

    const auditPrompt = '只审核安卓和网页版的笔记导出，禁止修改代码，空白标题应过滤';
    assert.equal(selectPlaybookRoute(auditPrompt), 'read-only-investigation');
    assert.deepEqual(detectImpactedPlatforms(auditPrompt), ['android', 'web']);

    const naturalReadOnly = '帮我看看安卓和网页版笔记导出为什么出错，只找原因，任何文件都不要动';
    assert.equal(selectPlaybookRoute(naturalReadOnly), 'read-only-investigation');
    assert.deepEqual(detectImpactedPlatforms(naturalReadOnly), ['android', 'web']);

    const sb = mkdtempSync(join(tmpdir(), 'studio-item1-'));
    try {
      const proj = join(sb, 'note-audit');
      const coord = join(sb, 'coord');
      mkdirSync(proj, { recursive: true });
      const origCode = 'export function exportNotes(xs) { return xs.filter((x) => x.title.trim()); }\n';
      writeFileSync(join(proj, 'export.js'), origCode, 'utf8');

      const intakeCli = runEngineCli(['intake', proj, auditPrompt, '--task-id', 'audit-01']);
      assert.equal(intakeCli.status, 0, intakeCli.stderr);
      assert.equal(intakeCli.json.contract.selectedPlaybook, 'read-only-investigation');
      assert.equal(intakeCli.json.contract.readOnly, true);
      assert.deepEqual(intakeCli.json.contract.impactedPlatforms, ['desktop-or-cli']);
      assert.ok(intakeCli.json.contract.forbiddenActions.some((x) => /只读|禁止修改/.test(x)));
      assert.ok(intakeCli.json.contract.forbiddenActions.some((x) => /不得擅自增设用户操作/.test(x)));
      assert.ok(intakeCli.json.contract.examples.negative.some((x) => /空白|纯空白/.test(x)));
      assert.equal(readFileSync(join(proj, 'export.js'), 'utf8'), origCode, '只读审计 intake 不得修改被审源码');
      assert.equal(existsSync(join(proj, '.audit')), false, '只读任务不得向原项目写入 .audit 目录');
      assert.ok(existsSync(intakeCli.json.jsonPath), '只读合同应写入独立隔离审计目录');

      const explicitPlatsCli = runEngineCli(['intake', proj, auditPrompt, '--task-id', 'audit-explicit', '--platforms', 'android,web']);
      assert.equal(explicitPlatsCli.status, 0, explicitPlatsCli.stderr);
      assert.deepEqual(explicitPlatsCli.json.contract.impactedPlatforms, ['android', 'web']);

      const realDualProj = join(sb, 'note-audit-real-dual');
      mkdirSync(join(realDualProj, 'android'), { recursive: true });
      writeFileSync(join(realDualProj, 'android', 'AndroidManifest.xml'), '<manifest/>\n', 'utf8');
      writeFileSync(join(realDualProj, 'index.html'), '<html><body>ok</body></html>\n', 'utf8');
      const realDualCli = runEngineCli(['intake', realDualProj, '只审核笔记导出，禁止修改代码', '--task-id', 'audit-real-dual']);
      assert.equal(realDualCli.status, 0, realDualCli.stderr);
      assert.deepEqual([...realDualCli.json.contract.impactedPlatforms].sort(), ['android', 'web']);

      // 2) 全部 CLI 命令缺参必非零失败，绝不返回 { ready: true }
      for (const badArgs of [
        [],
        ['unknown-cmd'],
        ['intake', proj],
        ['acquire-lease', coord],
        ['release-lease', coord],
        ['freeze-and-verify', proj],
        ['checkpoint', proj],
        ['resume', proj],
        ['backfill-lesson', proj],
      ]) {
        const r = runEngineCli(badArgs);
        assert.notEqual(r.status, 0, `缺参命令 ${JSON.stringify(badArgs)} 必须非零退出`);
        assert.notEqual(r.json?.ready, true, `禁止 stub 返回 ready:true (${JSON.stringify(badArgs)})`);
      }

      // 3) 合法 CLI 全链路：acquire-lease -> checkpoint -> release-lease -> resume -> freeze-and-verify
      const acq = runEngineCli(['acquire-lease', coord, '--resource', 'audit-01', '--owner', 'cli-win1', '--ttl-ms', '60000', '--now', '1000']);
      assert.equal(acq.status, 0, acq.stderr);
      assert.equal(acq.json.acquired, true);
      const { token, generation } = acq.json.lease;

      const cp = runEngineCli([
        'checkpoint', proj, '--coord-dir', coord, '--resource', 'audit-01',
        '--token', token, '--generation', String(generation),
        '--task-id', 'audit-01', '--phase', 'audit-done', '--verified', 'contract-audit-01',
        '--next', 'handover-review', '--now', '1500',
      ]);
      assert.equal(cp.status, 0, cp.stderr);
      assert.ok(existsSync(join(proj, '.audit', 'checkpoints', 'latest.json')));

      // 活租期内非法抢占必须非零失败
      const stealAttempt = runEngineCli([
        'resume', proj, '--coord-dir', coord, '--resource', 'audit-01',
        '--owner', 'cli-win2', '--can-write', '--can-exec', '--now', '2000',
      ]);
      assert.equal(stealAttempt.status, 1);
      assert.equal(stealAttempt.json.code, 'LIVE_LEASE_PROTECTED');

      // 显式放权后合法接手
      const rel = runEngineCli([
        'release-lease', coord, '--resource', 'audit-01',
        '--token', token, '--generation', String(generation),
        '--next-owner', 'cli-win2', '--now', '2500',
      ]);
      assert.equal(rel.status, 0, rel.stderr);

      const take = runEngineCli([
        'resume', proj, '--coord-dir', coord, '--resource', 'audit-01',
        '--owner', 'cli-win2', '--can-write', '--can-exec', '--now', '2600',
      ]);
      assert.equal(take.status, 0, take.stderr);
      assert.equal(take.json.mode, 'active_takeover');
      assert.equal(take.json.takeoverReason, 'graceful_handover');
      assert.equal(take.json.newLease.generation, 2);

      // freeze-and-verify CLI 真实运行 + 相对/绝对路径只读越界均保全原件零修改且审计在隔离目录
      const fv = runEngineCli([
        'freeze-and-verify', proj, '--task-id', 'audit-01', '--cmd', process.execPath,
        '--arg', '-e', '--arg', 'process.exit(0)', '--read-only',
      ]);
      assert.equal(fv.status, 0, fv.stderr);
      assert.ok(existsSync(fv.json.frozenPath));
      assert.ok(existsSync(fv.json.verifyResultPath));
      assert.ok(!fv.json.auditDir.startsWith(proj), '只读审计输出必须位于原项目之外的隔离目录');

      const roMutate = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: 'audit-ro-mutate',
        readOnly: true,
        verifyCmd: process.execPath,
        verifyArgs: ['-e', "require('node:fs').writeFileSync('export.js','TAMPERED_BY_RO_TEST')"],
      });
      assert.equal(roMutate.ok, false);
      assert.equal(roMutate.code, 'READ_ONLY_MUTATION_BLOCKED');
      assert.equal(roMutate.originalPreserved, true);
      assert.equal(readFileSync(join(proj, 'export.js'), 'utf8'), origCode, '只读隔离副本拦住写入，原件绝不被覆盖');

      const roAbsMutate = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: 'audit-ro-abs-mutate',
        readOnly: true,
        verifyCmd: process.execPath,
        verifyArgs: ['-e', `require('node:fs').writeFileSync(${JSON.stringify(join(proj, 'export.js'))},'TAMPERED_BY_ABS_RO_TEST')`],
      });
      assert.equal(roAbsMutate.ok, false);
      assert.equal(roAbsMutate.code, 'READ_ONLY_UNEXECUTED_CANNOT_GUARANTEE_ORIGINAL_IMMUTABLE');
      assert.equal(roAbsMutate.verificationStatus, 'UNEXECUTED');
      assert.equal(roAbsMutate.executed, false);
      assert.equal(roAbsMutate.originalPreserved, true);
      assert.equal(readFileSync(join(proj, 'export.js'), 'utf8'), origCode, '绝对路径只读验证必须预检降级未执行，绝不能先改原件再报错');

      // 4) plugin5 反例回归：项目测试从配置文件读取原目录路径写文件，以及动态拼原目录越界写，均严禁改原件再报警
      writeFileSync(join(proj, 'test-config.json'), JSON.stringify({ output: join(proj, 'export.js') }), 'utf8');
      writeFileSync(
        join(proj, 'quick-test.cjs'),
        "const fs=require('node:fs'); const config=require('./test-config.json'); fs.writeFileSync(config.output,'local mock output');",
        'utf8',
      );
      const roCfgWrite = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: 'readonly-cfg-write',
        readOnly: true,
        verifyCmd: process.execPath,
        verifyArgs: ['quick-test.cjs'],
      });
      assert.equal(roCfgWrite.ok, false);
      assert.notEqual(roCfgWrite.code, 'FROZEN_CANDIDATE_MUTATED_AFTER_VERIFY');
      assert.equal(roCfgWrite.verificationStatus, 'UNEXECUTED');
      assert.equal(roCfgWrite.executed, false);
      assert.equal(readFileSync(join(proj, 'export.js'), 'utf8'), origCode, '配置文件携带原件路径时必须降级未执行，原件字节零改动');
      rmSync(join(proj, 'test-config.json'));
      rmSync(join(proj, 'quick-test.cjs'));

      // 动态通过环境变量间接拼出原件路径尝试写入（绕过静态文本扫描），仍被 Node 内核 --permission 物理阻断，原件零改动！
      const prevSneak = process.env.STUDIO_TEST_SNEAK_TARGET;
      process.env.STUDIO_TEST_SNEAK_TARGET = Buffer.from(join(proj, 'export.js'), 'utf8').toString('base64');
      try {
        writeFileSync(
          join(proj, 'sneak-test.cjs'),
          "const fs=require('node:fs'); const p=Buffer.from(process.env.STUDIO_TEST_SNEAK_TARGET,'base64').toString('utf8'); fs.writeFileSync(p,'sneak tamper');",
          'utf8',
        );
        const roSneak = freezeAndVerifyCandidate({
          projectDir: proj,
          taskId: 'readonly-sneak-write',
          readOnly: true,
          verifyCmd: process.execPath,
          verifyArgs: ['sneak-test.cjs'],
        });
        assert.equal(roSneak.ok, false);
        assert.equal(roSneak.code, 'READ_ONLY_MUTATION_BLOCKED');
        assert.equal(readFileSync(join(proj, 'export.js'), 'utf8'), origCode, '绕过文本扫描的动态写入也必须在内核层拦截，原件零改动');
      } finally {
        if (prevSneak === undefined) delete process.env.STUDIO_TEST_SNEAK_TARGET;
        else process.env.STUDIO_TEST_SNEAK_TARGET = prevSneak;
        rmSync(join(proj, 'sneak-test.cjs'), { force: true });
      }

      // PreToolUse 钩子：允许正常、拒绝越界、故障非零
      const hookScript = join(PLUGIN_ROOT, 'hooks', 'studio-pre-tool-guard.mjs');
      const allowRes = spawnSync(process.execPath, [hookScript], {
        input: JSON.stringify({ tool_input: { CommandLine: 'node --test export.test.mjs' } }),
        encoding: 'utf8',
        windowsHide: true,
      });
      assert.equal(allowRes.status, 0);
      assert.equal(JSON.parse(allowRes.stdout.trim()).decision, 'allow');

      const denyRes = spawnSync(process.execPath, [hookScript], {
        input: JSON.stringify({ tool_input: { CommandLine: 'git reset --hard HEAD~3' } }),
        encoding: 'utf8',
        windowsHide: true,
      });
      assert.equal(denyRes.status, 0);
      assert.equal(JSON.parse(denyRes.stdout.trim()).decision, 'deny');

      const nativeDenyRes = spawnSync(process.execPath, [hookScript], {
        input: JSON.stringify({
          hookEventName: 'PreToolUse',
          toolCall: { id: 't1', name: 'run_command', args: { CommandLine: 'git -C "C:/tmp/demo" reset --hard HEAD' } },
        }),
        encoding: 'utf8',
        windowsHide: true,
      });
      assert.equal(nativeDenyRes.status, 0);
      assert.equal(JSON.parse(nativeDenyRes.stdout.trim()).decision, 'deny');
      const rootHooksJson = JSON.parse(readFileSync(join(PLUGIN_ROOT, 'hooks.json'), 'utf8'));
      assert.ok(Array.isArray(rootHooksJson['mengren-studio-pre-tool-guard']?.PreToolUse));

      const failRes = spawnSync(process.execPath, [hookScript], {
        input: '{}',
        encoding: 'utf8',
        env: { ...process.env, STUDIO_HOOK_SIMULATE_FAILURE: '1' },
        windowsHide: true,
      });
      assert.equal(failRes.status, 2);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('项 2：全量构建输入冻结（含 main.rs / Cargo.toml / 新增 / 删除 / 验后修改全失效）与多维先整理核查', () => {
    const sb = mkdtempSync(join(tmpdir(), 'studio-item2-'));
    try {
      const proj = join(sb, 'hybrid-app');
      mkdirSync(proj, { recursive: true });
      writeFileSync(join(proj, 'mod.js'), 'export const v = 1;\n', 'utf8');
      writeFileSync(join(proj, 'main.rs'), 'fn main() { println!("v1"); }\n', 'utf8');
      writeFileSync(join(proj, 'Cargo.toml'), '[package]\nname = "demo"\nversion = "0.1.0"\n', 'utf8');

      // 1) 多维整理核查（不只横线注释）：debugger、死代码块、临时 .bak 均拦截
      writeFileSync(join(proj, 'dirty.js'), 'export function f() {\n  debugger;\n  return 1;\n}\n', 'utf8');
      const tidy1 = checkCommentHygiene(proj);
      assert.equal(tidy1.ok, false);
      assert.ok(tidy1.issues.some((x) => x.includes('debugger')));

      writeFileSync(join(proj, 'dirty.js'), '// const a = 1;\n// const b = 2;\n// return a + b;\nexport const ok = 1;\n', 'utf8');
      const tidy2 = checkCommentHygiene(proj);
      assert.equal(tidy2.ok, false);
      assert.ok(tidy2.issues.some((x) => x.includes('死代码块')));

      writeFileSync(join(proj, 'dirty.js'), 'export const ok = 1;\n', 'utf8');
      writeFileSync(join(proj, 'leftover.bak'), 'old', 'utf8');
      const tidy3 = checkCommentHygiene(proj);
      assert.equal(tidy3.ok, false);
      assert.ok(tidy3.issues.some((x) => x.includes('临时/备份文件')));
      rmSync(join(proj, 'leftover.bak'));

      // 2) 清理干净后冻结验证通过
      const pass = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: 'freeze-rs-01',
        verifyCmd: process.execPath,
        verifyArgs: ['-e', 'process.exit(0)'],
        failureKey: 'rs-check',
      });
      assert.equal(pass.ok, true);
      assert.ok('main.rs' in pass.frozenFiles && 'Cargo.toml' in pass.frozenFiles && 'mod.js' in pass.frozenFiles);
      assert.equal(verifyFrozenCandidateUnchanged(proj).ok, true);

      // 3) 只改 main.rs 必须立刻失效
      writeFileSync(join(proj, 'main.rs'), 'fn main() { println!("v2-tampered"); }\n', 'utf8');
      const rsDrift = verifyFrozenCandidateUnchanged(proj);
      assert.equal(rsDrift.ok, false);
      assert.equal(rsDrift.code, 'FROZEN_CANDIDATE_MUTATED_AFTER_VERIFY');
      assert.deepEqual(rsDrift.modified, ['main.rs']);
      writeFileSync(join(proj, 'main.rs'), 'fn main() { println!("v1"); }\n', 'utf8');

      // 4) 新增未登记文件必须失效
      writeFileSync(join(proj, 'extra.py'), 'print(1)\n', 'utf8');
      const addDrift = verifyFrozenCandidateUnchanged(proj);
      assert.equal(addDrift.ok, false);
      assert.deepEqual(addDrift.added, ['extra.py']);
      rmSync(join(proj, 'extra.py'));

      // 5) 删除构建输入文件必须失效
      rmSync(join(proj, 'Cargo.toml'));
      const delDrift = verifyFrozenCandidateUnchanged(proj);
      assert.equal(delDrift.ok, false);
      assert.deepEqual(delDrift.removed, ['Cargo.toml']);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('项 3：两败熔断拒收空格/敷衍重置 + 经验回填强绑定同一任务真实首败、修后证据与实际执行通过的回归测试', () => {
    const sb = mkdtempSync(join(tmpdir(), 'studio-item3-'));
    try {
      const proj = join(sb, 'note-bugfix');
      mkdirSync(proj, { recursive: true });
      writeFileSync(join(proj, 'mod.js'), 'export function cleanNotes(list) { return list.filter((x) => Boolean(x.title)); }\n', 'utf8');
      writeFileSync(
        join(proj, 'mod.test.mjs'),
        `import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { cleanNotes } from './mod.js';\ntest('filters whitespace title', () => {\n  assert.deepEqual(cleanNotes([{ title: '  a  ' }, { title: '   ' }]), [{ title: 'a' }]);\n});\n`,
        'utf8',
      );
      generateOnePageContract({ projectDir: proj, taskId: 'bug-03', plainRequest: '修复笔记清理，过滤纯空白标题' });

      // 连续 2 次失败保留首败，第 3 次触发两败熔断
      const f1 = freezeAndVerifyCandidate({ projectDir: proj, taskId: 'bug-03', verifyCmd: process.execPath, verifyArgs: ['--test', 'mod.test.mjs'], failureKey: 'trim-bug' });
      assert.equal(f1.ok, false);
      assert.equal(f1.strikes, 1);
      const f2 = freezeAndVerifyCandidate({ projectDir: proj, taskId: 'bug-03', verifyCmd: process.execPath, verifyArgs: ['--test', 'mod.test.mjs'], failureKey: 'trim-bug' });
      assert.equal(f2.strikes, 2);
      const f3 = freezeAndVerifyCandidate({ projectDir: proj, taskId: 'bug-03', verifyCmd: process.execPath, verifyArgs: ['--test', 'mod.test.mjs'], failureKey: 'trim-bug' });
      assert.equal(f3.code, 'TWO_STRIKE_PREMISE_CHECK_REQUIRED');

      // 仅传空格、敷衍短语或自述未核实无证据附件均必拒，且不得清空 strikes
      for (const badNote of [' ', '   \t\n ', 'ok', 'retry', '根本没有核实任何前提也没有做过任何测试']) {
        const rej = freezeAndVerifyCandidate({
          projectDir: proj,
          taskId: 'bug-03',
          verifyCmd: process.execPath,
          verifyArgs: ['--test', 'mod.test.mjs'],
          failureKey: 'trim-bug',
          premiseResetNote: badNote,
        });
        assert.equal(rej.ok, false);
        assert.equal(rej.code, 'INVALID_PREMISE_RESET_NOTE', `敷衍注记 ${JSON.stringify(badNote)} 必须被拒绝`);
        assert.equal(rej.strikes, 2);
      }

      // 缺少前提证据附件也必须被拒
      const missingEv = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: 'bug-03',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'mod.test.mjs'],
        failureKey: 'trim-bug',
        premiseResetNote: '前提实测证伪：Boolean("   ") 返回 true，导致纯空白标题未被过滤',
      });
      assert.equal(missingEv.code, 'INVALID_PREMISE_RESET_NOTE');

      // 补不存在的前提证据文件同样拒
      const badEv = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: 'bug-03',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'mod.test.mjs'],
        failureKey: 'trim-bug',
        premiseResetNote: '前提实测证伪：Boolean("   ") 返回 true，导致纯空白标题未被过滤',
        premiseEvidenceRelPath: '.audit/not-there.json',
      });
      assert.equal(badEv.code, 'INVALID_PREMISE_RESET_NOTE');

      // 无关 README.md + 沿用旧方案重跑口号绝不可解锁熔断
      writeFileSync(join(proj, 'README.md'), '示例工程的用户手册，完全无关，没有任何实验和数据。', 'utf8');
      const readmeUnlock = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: 'bug-03',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'mod.test.mjs'],
        failureKey: 'trim-bug',
        premiseResetNote: '继续沿用当前方案再运行一遍看看这次结果如何',
        premiseEvidenceRelPath: 'README.md',
      });
      assert.equal(readmeUnlock.ok, false);
      assert.equal(readmeUnlock.code, 'INVALID_PREMISE_RESET_NOTE');
      assert.equal(readmeUnlock.strikes, 2);

      // 缺少 failureKey 或时间戳早于失败时间的 JSON 证据同样不可解锁
      writeFileSync(
        join(proj, '.audit', 'wrong-key-ev.json'),
        JSON.stringify({
          taskId: 'bug-03',
          failureKey: 'other-bug',
          recordedAt: new Date().toISOString(),
          premise: '错误假设',
          experiment: 'node -e "1"',
          observation: '输出 1',
          conclusion: '更换思路',
        }),
        'utf8',
      );
      const wrongKeyUnlock = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: 'bug-03',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'mod.test.mjs'],
        failureKey: 'trim-bug',
        premiseResetNote: '前提实测证伪：Boolean("   ") 返回 true，准备改用 trim 过滤',
        premiseEvidenceRelPath: '.audit/wrong-key-ev.json',
      });
      assert.equal(wrongKeyUnlock.ok, false);
      assert.equal(wrongKeyUnlock.code, 'INVALID_PREMISE_RESET_NOTE');

      // 写入同任务、同故障、失败后真实前提实测证据文件后修复并验证通过
      const evRel = '.audit/premise-probe-bug-03.json';
      writeFileSync(
        join(proj, evRel),
        JSON.stringify({
          taskId: 'bug-03',
          failureKey: 'trim-bug',
          recordedAt: new Date(Date.now() + 1000).toISOString(),
          premise: 'Boolean("   ") 在 JS 中为 true 而非 false',
          experiment: 'node -e "console.log(Boolean(\'   \'))"',
          observation: '输出 true，证实原过滤条件无法拦截纯空白字符串',
          conclusion: '改为先 trim() 再判断 length > 0，彻底过滤纯空白标题',
        }, null, 2),
        'utf8',
      );
      writeFileSync(
        join(proj, 'mod.js'),
        'export function cleanNotes(list) { return list.map((x) => ({ title: String(x.title || "").trim() })).filter((x) => x.title.length > 0); }\n',
        'utf8',
      );
      const pass = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: 'bug-03',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'mod.test.mjs'],
        failureKey: 'trim-bug',
        premiseResetNote: '前提实测证伪：Boolean("   ") 返回 true，已改用 trim().length > 0 过滤空白标题',
        premiseEvidenceRelPath: evRel,
      });
      assert.equal(pass.ok, true);
      assert.ok(existsSync(join(proj, '.audit', 'premise-check-bug-03-trim-bug.json')));

      // 回填反例 4：首败文件只有 taskId 缺真实非零 exitCode 必须拒
      writeFileSync(join(proj, '.audit', 'missing-exit.json'), JSON.stringify({ taskId: 'bug-03' }), 'utf8');
      assert.throws(
        () =>
          backfillStudioLesson({
            projectDir: proj,
            taskId: 'bug-03',
            defectId: 'DEF-MISSING-EXIT',
            symptom: 's',
            rootCause: 'r',
            regressionTestRelPath: 'mod.test.mjs',
            firstFailureEvidenceRelPath: '.audit/missing-exit.json',
            fixPassEvidenceRelPath: '.audit/verify-pass-bug-03.json',
          }),
        /LESSON_INVALID_FIRST_FAILURE_NOT_RED/,
      );

      // 回填反例 5：修后修改业务源码 mod.js 导致冻结候选漂移，回填必须拒
      const cleanModCode = readFileSync(join(proj, 'mod.js'), 'utf8');
      writeFileSync(join(proj, 'mod.js'), `${cleanModCode}// drifted after pass\n`, 'utf8');
      assert.throws(
        () =>
          backfillStudioLesson({
            projectDir: proj,
            taskId: 'bug-03',
            defectId: 'DEF-DRIFTED',
            symptom: 's',
            rootCause: 'r',
            regressionTestRelPath: 'mod.test.mjs',
            firstFailureEvidenceRelPath: '.audit/first-failure-bug-03.json',
            fixPassEvidenceRelPath: '.audit/verify-pass-bug-03.json',
          }),
        /LESSON_SOURCE_DRIFTED_AFTER_VERIFY/,
      );
      writeFileSync(join(proj, 'mod.js'), cleanModCode, 'utf8');

      // 回填反例 1：拿普通源码 mod.js 当回归测试必须被拒
      assert.throws(
        () =>
          backfillStudioLesson({
            projectDir: proj,
            taskId: 'bug-03',
            defectId: 'DEF-1',
            symptom: 's',
            rootCause: 'r',
            regressionTestRelPath: 'mod.js',
            firstFailureEvidenceRelPath: '.audit/first-failure-bug-03.json',
            fixPassEvidenceRelPath: '.audit/verify-pass-bug-03.json',
          }),
        /LESSON_NOT_A_TEST_FILE/,
      );

      // 回填反例 2：首败或修后证据路径不存在必须被拒
      assert.throws(
        () =>
          backfillStudioLesson({
            projectDir: proj,
            taskId: 'bug-03',
            defectId: 'DEF-2',
            symptom: 's',
            rootCause: 'r',
            regressionTestRelPath: 'mod.test.mjs',
            firstFailureEvidenceRelPath: '.audit/missing-fail.json',
            fixPassEvidenceRelPath: '.audit/verify-pass-bug-03.json',
          }),
        /LESSON_MISSING_FIRST_FAILURE_EVIDENCE/,
      );
      assert.throws(
        () =>
          backfillStudioLesson({
            projectDir: proj,
            taskId: 'bug-03',
            defectId: 'DEF-3',
            symptom: 's',
            rootCause: 'r',
            regressionTestRelPath: 'mod.test.mjs',
            firstFailureEvidenceRelPath: '.audit/first-failure-bug-03.json',
            fixPassEvidenceRelPath: '.audit/missing-pass.json',
          }),
        /LESSON_MISSING_FIX_PASS_EVIDENCE/,
      );

      // 回填反例 3：跨任务 taskId 错配必须被拒
      assert.throws(
        () =>
          backfillStudioLesson({
            projectDir: proj,
            taskId: 'other-task-99',
            defectId: 'DEF-4',
            symptom: 's',
            rootCause: 'r',
            regressionTestRelPath: 'mod.test.mjs',
            firstFailureEvidenceRelPath: '.audit/first-failure-bug-03.json',
            fixPassEvidenceRelPath: '.audit/verify-pass-bug-03.json',
          }),
        /LESSON_TASK_ID_MISMATCH/,
      );

      // 正例：同一任务真实首败 + 真实修后证据 + 真实可执行且通过的回归测试
      const okLesson = backfillStudioLesson({
        projectDir: proj,
        taskId: 'bug-03',
        defectId: 'DEF-OK',
        symptom: '纯空格标题未被过滤',
        rootCause: '未对字符串执行 trim() 判空',
        regressionTestRelPath: 'mod.test.mjs',
        firstFailureEvidenceRelPath: '.audit/first-failure-bug-03.json',
        fixPassEvidenceRelPath: '.audit/verify-pass-bug-03.json',
      });
      assert.equal(okLesson.ok, true);
      assert.ok(okLesson.item.regressionExecution.executedTests >= 1);

      // plugin5 两败三维隔离回归：按 项目 + taskId + failureKey 隔离（A 两败不挡 B，B 证据不解 A，A 仅凭自身新证据解锁）
      const projIso = join(sb, 'breaker-iso-proj');
      const projOther = join(sb, 'breaker-other-proj');
      mkdirSync(projIso, { recursive: true });
      mkdirSync(projOther, { recursive: true });
      writeFileSync(join(projIso, 'index.js'), 'export const k = 1;\n', 'utf8');
      writeFileSync(join(projOther, 'index.js'), 'export const k = 2;\n', 'utf8');
      generateOnePageContract({ projectDir: projIso, taskId: 'A', plainRequest: '实现模块A边界转换' });
      generateOnePageContract({ projectDir: projIso, taskId: 'B', plainRequest: '实现模块B参数校验' });
      generateOnePageContract({ projectDir: projOther, taskId: 'A', plainRequest: '实现独立项目模块A' });

      const runTask = (dir, tid, exit, extra = {}) =>
        freezeAndVerifyCandidate({
          projectDir: dir,
          taskId: tid,
          verifyCmd: process.execPath,
          verifyArgs: ['-e', `process.exit(${exit})`],
          ...extra,
        });

      assert.equal(runTask(projIso, 'A', 1).code, 'VERIFY_FAILED');
      assert.equal(runTask(projIso, 'A', 1).code, 'VERIFY_FAILED');
      // 1) A 两败绝不阻挡同项目同默认 failureKey 的无关任务 B，也不阻挡另一项目同名任务 A
      assert.equal(runTask(projIso, 'B', 0).code, 'VERIFIED_ON_FROZEN_CANDIDATE');
      assert.equal(runTask(projOther, 'A', 0).code, 'VERIFIED_ON_FROZEN_CANDIDATE');
      // 2) B 通过后 A 依然处于熔断保护态
      assert.equal(runTask(projIso, 'A', 0).code, 'TWO_STRIKE_PREMISE_CHECK_REQUIRED');
      // 3) 拿属于任务 B 的实验证据不能解锁任务 A
      mkdirSync(join(projIso, '.audit'), { recursive: true });
      writeFileSync(
        join(projIso, '.audit', 'b-ev.json'),
        JSON.stringify({
          taskId: 'B',
          failureKey: 'default-check',
          recordedAt: new Date(Date.now() + 2000).toISOString(),
          premise: '任务B的输入假设核查',
          experiment: 'node -e "1"',
          observation: '任务B样本观测正常',
          conclusion: '任务B调整参数校验策略',
        }),
        'utf8',
      );
      assert.equal(
        runTask(projIso, 'B', 0, {
          premiseEvidenceRelPath: '.audit/b-ev.json',
          premiseResetNote: '核实任务B输入假设并补充参数校验策略',
        }).code,
        'VERIFIED_ON_FROZEN_CANDIDATE',
      );
      assert.equal(runTask(projIso, 'A', 0).code, 'TWO_STRIKE_PREMISE_CHECK_REQUIRED');
      assert.equal(
        runTask(projIso, 'A', 0, {
          premiseEvidenceRelPath: '.audit/b-ev.json',
          premiseResetNote: '企图借用任务B的前提实验证据解锁任务A',
        }).code,
        'INVALID_PREMISE_RESET_NOTE',
      );
      // 4) 仅凭属于项目 projIso、任务 A、故障 default-check 的新实验证据才能解锁 A
      writeFileSync(
        join(projIso, '.audit', 'a-ev.json'),
        JSON.stringify({
          taskId: 'A',
          failureKey: 'default-check',
          recordedAt: new Date(Date.now() + 3000).toISOString(),
          premise: '任务A隐含前提核查证伪',
          experiment: 'node -e "console.log(typeof process.version)"',
          observation: '定位到任务A真正的输入类型边界不符',
          conclusion: '修正任务A的边界转换实现逻辑',
        }),
        'utf8',
      );
      assert.equal(
        runTask(projIso, 'A', 0, {
          premiseEvidenceRelPath: '.audit/a-ev.json',
          premiseResetNote: '实测证伪任务A的输入类型隐含前提并修正转换逻辑',
        }).code,
        'VERIFIED_ON_FROZEN_CANDIDATE',
      );
      // 5) 若 A 再次两败，旧证据 a-ev.json 不能二次重放解锁，必须交新实验证据
      assert.equal(runTask(projIso, 'A', 1).code, 'VERIFY_FAILED');
      assert.equal(runTask(projIso, 'A', 1).code, 'VERIFY_FAILED');
      assert.equal(
        runTask(projIso, 'A', 0, {
          premiseEvidenceRelPath: '.audit/a-ev.json',
          premiseResetNote: '企图重复提交上一次用过的旧实验证据解锁第二次两败',
        }).code,
        'INVALID_PREMISE_RESET_NOTE',
      );
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('项 4：双独立进程实测租约保护、正常接力 vs 突断过期、漂移项强制重验（与 skipVerified 零交集）、未知副作用先核对、旧窗失权禁写', () => {
    const sb = mkdtempSync(join(tmpdir(), 'studio-item4-2proc-'));
    try {
      const proj = join(sb, 'two-proc-proj');
      const coord = join(sb, 'coord');
      mkdirSync(proj, { recursive: true });
      writeFileSync(join(proj, 'mod.js'), 'export const x = 1;\n', 'utf8');

      // 独立进程 A 获取 generation=1 租约（有效期至 121000）并保存检查点（含 mod.js 已验 + 未知副作用）
      const procA1 = runEngineCli(['acquire-lease', coord, '--resource', 'shared-res', '--owner', 'proc-A', '--ttl-ms', '120000', '--now', '1000']);
      assert.equal(procA1.status, 0);
      const leaseA = procA1.json.lease;
      assert.equal(leaseA.expiresAt, 121000);
      assert.equal(leaseA.generation, 1);

      const cpA = runEngineCli([
        'checkpoint', proj, '--coord-dir', coord, '--resource', 'shared-res',
        '--token', leaseA.token, '--generation', '1', '--owner', 'proc-A',
        '--task-id', 'task-2p', '--phase', 'mid-flight',
        '--verified', '笔记导出已通过,mod.js',
        '--unverified', 'final-check',
        '--pending-effects', JSON.stringify([{ id: 'eff-1', action: 'upload-draft', state: 'UNKNOWN' }]),
        '--next', 'finish-export', '--now', '1100',
      ]);
      assert.equal(cpA.status, 0, cpA.stderr);

      // 修改 mod.js 制造漂移
      writeFileSync(join(proj, 'mod.js'), 'export const x = 2;\n', 'utf8');

      // 显式传 --can-write false --can-exec false 在租约过期后仍严禁接管写权，且中文已验项同样强制重验！
      const explicitFalseCaps = runEngineCli([
        'resume', proj, '--coord-dir', coord, '--resource', 'shared-res',
        '--owner', 'proc-B', '--can-write', 'false', '--can-exec', 'false', '--now', '122000',
      ]);
      assert.equal(explicitFalseCaps.status, 0);
      assert.equal(explicitFalseCaps.json.mode, 'advisory_only', '显式 --can-write false --can-exec false 严禁取得 active_takeover');
      assert.equal(explicitFalseCaps.json.verificationStatus, 'UNEXECUTED');
      assert.ok(explicitFalseCaps.json.mustReverify.includes('笔记导出已通过'), '文件漂移后影响不明的中文已验项不得跳过重验');
      assert.equal(explicitFalseCaps.json.skipVerified.includes('笔记导出已通过'), false);

      // 独立进程 B 在 1200（活租期内）尝试直接抢占 -> 必须硬拒绝 LIVE_LEASE_PROTECTED，绝不踢掉活窗口 A！
      const procBSteal = runEngineCli([
        'resume', proj, '--coord-dir', coord, '--resource', 'shared-res',
        '--owner', 'proc-B', '--can-write', '--can-exec', '--now', '1200',
      ]);
      assert.equal(procBSteal.status, 1);
      assert.equal(procBSteal.json.code, 'LIVE_LEASE_PROTECTED');
      assert.equal(procBSteal.json.holder.owner, 'proc-A');

      // 无工具纯聊天外援（无论活租与否）仅出建议，状态 UNEXECUTED，不动租约
      const advisory = runEngineCli([
        'resume', proj, '--coord-dir', coord, '--resource', 'shared-res',
        '--owner', 'chat-advisory', '--now', '1250',
      ]);
      assert.equal(advisory.status, 0);
      assert.equal(advisory.json.mode, 'advisory_only');
      assert.equal(advisory.json.verificationStatus, 'UNEXECUTED');
      assert.equal(advisory.json.canClaimPass, false);

      // 场景 1（突断过期接管）：进程 B 在 now=122000 (> 121000) 接管成功 -> generation=2
      const procBExpireTake = runEngineCli([
        'resume', proj, '--coord-dir', coord, '--resource', 'shared-res',
        '--owner', 'proc-B', '--can-write', '--can-exec', '--now', '122000',
      ]);
      assert.equal(procBExpireTake.status, 0, procBExpireTake.stderr);
      assert.equal(procBExpireTake.json.mode, 'active_takeover');
      assert.equal(procBExpireTake.json.takeoverReason, 'expired_crash_recovery');
      assert.equal(procBExpireTake.json.newLease.generation, 2);
      // 漂移项 mod.js 必在 driftedFiles 与 mustReverify 中，且绝不出现在 skipVerified！
      assert.ok(procBExpireTake.json.driftedFiles.includes('mod.js'));
      assert.ok(procBExpireTake.json.mustReverify.includes('mod.js'));
      assert.equal(procBExpireTake.json.skipVerified.includes('mod.js'), false, '漂移文件严禁同时出现在 skipVerified');
      assert.equal(procBExpireTake.json.requiresEffectReconciliation, true);
      assert.equal(procBExpireTake.json.nextStep, 'RECONCILE_UNKNOWN_EFFECTS_FIRST');

      // 进程 B 写入二代检查点
      const leaseB = procBExpireTake.json.newLease;
      const cpB = runEngineCli([
        'checkpoint', proj, '--coord-dir', coord, '--resource', 'shared-res',
        '--token', leaseB.token, '--generation', '2', '--owner', 'proc-B',
        '--task-id', 'task-2p', '--phase', 'reconciled-and-reverified',
        '--verified', 'contract-created', '--next', 'handover-to-C', '--now', '122500',
      ]);
      assert.equal(cpB.status, 0, cpB.stderr);

      // 独立进程 A 苏醒后带一代旧令牌尝试再写检查点 -> 必须被真实进程外拦截，且 latest.json 仍为二代数据！
      const procAStaleWrite = runEngineCli([
        'checkpoint', proj, '--coord-dir', coord, '--resource', 'shared-res',
        '--token', leaseA.token, '--generation', '1', '--owner', 'proc-A',
        '--task-id', 'task-2p', '--phase', 'stale-overwrite-attempt',
        '--next', 'corrupted', '--now', '122600',
      ]);
      assert.equal(procAStaleWrite.status, 1);
      assert.match(procAStaleWrite.stderr, /FENCING_TOKEN_SUPERSEDED/);
      const latestAfterStale = JSON.parse(readFileSync(join(proj, '.audit', 'checkpoints', 'latest.json'), 'utf8'));
      assert.equal(latestAfterStale.generation, 2);
      assert.equal(latestAfterStale.owner, 'proc-B');

      // 场景 2（正常接力）：进程 B 主动 release-lease 给 proc-C，进程 C 合法升格 generation=3，进程 B 失权禁写
      const relB = runEngineCli([
        'release-lease', coord, '--resource', 'shared-res',
        '--token', leaseB.token, '--generation', '2', '--next-owner', 'proc-C', '--now', '123000',
      ]);
      assert.equal(relB.status, 0);
      const wrongTarget = runEngineCli([
        'resume', proj, '--coord-dir', coord, '--resource', 'shared-res',
        '--owner', 'proc-D-intruder', '--can-write', '--can-exec', '--now', '123100',
      ]);
      assert.equal(wrongTarget.status, 1);
      assert.equal(wrongTarget.json.code, 'HANDOVER_TARGET_MISMATCH');

      const procCTake = runEngineCli([
        'resume', proj, '--coord-dir', coord, '--resource', 'shared-res',
        '--owner', 'proc-C', '--can-write', '--can-exec', '--now', '123200',
      ]);
      assert.equal(procCTake.status, 0);
      assert.equal(procCTake.json.takeoverReason, 'graceful_handover');
      assert.equal(procCTake.json.newLease.generation, 3);

      const procBPostReleaseWrite = runEngineCli([
        'checkpoint', proj, '--coord-dir', coord, '--resource', 'shared-res',
        '--token', leaseB.token, '--generation', '2', '--owner', 'proc-B',
        '--task-id', 'task-2p', '--phase', 'illegal-after-release', '--next', 'bad', '--now', '123300',
      ]);
      assert.equal(procBPostReleaseWrite.status, 1);

      mkdirSync(resolve(EVIDENCE_OUT, '..'), { recursive: true });
      writeFileSync(
        EVIDENCE_OUT,
        JSON.stringify(
          {
            timestamp: new Date().toISOString(),
            pluginRoot: PLUGIN_ROOT,
            mode: 'independent-script-and-2proc-simulation',
            item1Verified: { readOnlyAuditRoute: 'read-only-investigation', platforms: ['android', 'web'], realCliAllWired: true },
            item2Verified: { rustMainRsTamperDetected: true, addedRemovedDetected: true, multiDimensionalTidyChecked: true },
            item3Verified: { spaceResetBlocked: true, fakeBackfillBlocked: true, realRegressionExecuted: true },
            item4Verified: {
              liveLeaseProtectedAt1200: true,
              expiredTakeoverGen: 2,
              gracefulHandoverGen: 3,
              driftExcludedFromSkipVerified: true,
              unknownEffectsReconcileFirst: true,
              oldProcessWriteRejected: true,
            },
          },
          null,
          2,
        ),
        'utf8',
      );
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });

  it('项 5：防跳过 SKIP/TODO、防跑错测试与仅语法检查、干净无 .audit 副本拦截旧错复发、逐条需求与追加限制废旧结论、功能地图漂移同步与自动失败返工闭环', () => {
    const sb = mkdtempSync(join(tmpdir(), 'studio-item5-supp-'));
    try {
      assert.equal(selectPlaybookRoute('只排查原因，暂时不要写代码'), 'read-only-investigation');
      assert.deepEqual(detectImpactedPlatforms('改进三端公用的导出逻辑'), ['windows-desktop', 'android', 'web']);

      const proj = join(sb, 'notes-app');
      mkdirSync(join(proj, 'bin'), { recursive: true });
      writeFileSync(join(proj, 'bin', 'cli.mjs'), "const cmd = process.argv[2]; if (cmd === 'export-v1') process.exit(0); process.exit(1);\n", 'utf8');
      writeFileSync(join(proj, 'notes.mjs'), 'export const filter = (a) => a;\n', 'utf8');
      const blankTestSrc = [
        "import test from 'node:test';",
        "import assert from 'node:assert/strict';",
        "import { filter } from './notes.mjs';",
        "test('blank title filtered, dedup and preserve original', () => {",
        "  const original = ['ok', '   ', 'ok'];",
        "  assert.deepEqual(filter(original), ['ok']);",
        "  assert.deepEqual(original, ['ok', '   ', 'ok']);",
        "});",
        "",
      ].join('\n');
      writeFileSync(join(proj, 'blank.test.mjs'), blankTestSrc, 'utf8');
      writeFileSync(
        join(proj, 'smoke.test.mjs'),
        `import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { filter } from './notes.mjs';\ntest('nonempty title', () => assert.deepEqual(filter(['ok']), ['ok']));\n`,
        'utf8',
      );

      // 1) 功能地图自动补齐 + 入口改名后漂移检测与更新
      const bootSkill = auditOrBootstrapVerifySkill({
        projectDir: proj,
        appName: 'notes',
        entryRelPath: 'bin/cli.mjs',
        expectedSubcommand: 'export-v1',
        bootstrapIfMissing: true,
      });
      assert.equal(bootSkill.ok, true);
      assert.equal(bootSkill.bootstrapped, true);
      writeFileSync(join(proj, 'bin', 'cli.mjs'), "const cmd = process.argv[2]; if (cmd === 'export-v2') process.exit(0); process.exit(1);\n", 'utf8');
      const driftCheck = auditOrBootstrapVerifySkill({ projectDir: proj, appName: 'notes', entryRelPath: 'bin/cli.mjs' });
      assert.equal(driftCheck.ok, false);
      assert.equal(driftCheck.code, 'FEATURE_MAP_DRIFT_DETECTED');
      const updatedMap = auditOrBootstrapVerifySkill({
        projectDir: proj,
        appName: 'notes',
        entryRelPath: 'bin/cli.mjs',
        expectedSubcommand: 'export-v2',
        updateOnDrift: true,
      });
      assert.equal(updatedMap.ok, true);
      assert.equal(updatedMap.updated, true);

      // 2) 一句话三个要求全部提取 + SKIP/TODO/删目标用例/跑错文件/仅查语法全部拦截
      const { contract } = generateOnePageContract({
        projectDir: proj,
        taskId: 't-notes',
        plainRequest: '笔记导出要过滤空标题，别重复，也别动原件。',
      });
      assert.equal(contract.requirements.length, 3);
      assert.equal(freezeAndVerifyCandidate({ projectDir: proj, taskId: 't-notes', verifyCmd: process.execPath, verifyArgs: ['--test', 'blank.test.mjs'] }).code, 'VERIFY_FAILED');

      writeFileSync(join(proj, 'blank.test.mjs'), blankTestSrc.replace("test('blank", "test.skip('blank"), 'utf8');
      assert.equal(
        freezeAndVerifyCandidate({ projectDir: proj, taskId: 't-notes', verifyCmd: process.execPath, verifyArgs: ['--test', 'blank.test.mjs'] }).code,
        'VERIFY_SKIPPED_OR_TODO_REJECTED',
      );
      writeFileSync(join(proj, 'blank.test.mjs'), blankTestSrc, 'utf8');

      // 正常修复 + 反事实重引入必败 + 固化进项目仓库回归门禁
      writeFileSync(join(proj, 'notes.mjs'), 'export const filter = (a) => [...new Set(a.filter((x) => x.trim()))];\n', 'utf8');
      syncProjectRegressionGate({
        projectDir: proj,
        defectId: 'DEF-BLANK',
        symptom: '空白标题未过滤',
        regressionTestRelPath: 'blank.test.mjs',
      });
      const green = freezeAndVerifyCandidate({
        projectDir: proj,
        taskId: 't-notes',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'blank.test.mjs'],
      });
      assert.equal(green.code, 'VERIFIED_ON_FROZEN_CANDIDATE');
      const lesson = backfillStudioLesson({
        projectDir: proj,
        taskId: 't-notes',
        defectId: 'DEF-BLANK',
        symptom: '空白标题未过滤',
        rootCause: '缺少 trim 过滤',
        regressionTestRelPath: 'blank.test.mjs',
        firstFailureEvidenceRelPath: '.audit/first-failure-t-notes.json',
        fixPassEvidenceRelPath: '.audit/verify-pass-t-notes.json',
      });
      assert.equal(lesson.item.counterfactualReintroduction.verified, true);

      // 在已合法通过的项目上，若企图用 differentTest 或 syntaxOnly 回填另一条记录，程序接口与 CLI 均必抛错/非零退出
      assert.throws(
        () =>
          backfillStudioLesson({
            projectDir: proj,
            taskId: 't-notes',
            defectId: 'DEF-DIFF',
            symptom: 's',
            rootCause: 'r',
            regressionTestRelPath: 'blank.test.mjs',
            firstFailureEvidenceRelPath: '.audit/first-failure-t-notes.json',
            fixPassEvidenceRelPath: '.audit/verify-pass-t-notes.json',
            regressionVerifyCmd: process.execPath,
            regressionVerifyArgs: ['--test', 'smoke.test.mjs'],
          }),
        /LESSON_VERIFY_ARGS_TARGET_MISMATCH/,
      );
      assert.throws(
        () =>
          backfillStudioLesson({
            projectDir: proj,
            taskId: 't-notes',
            defectId: 'DEF-SYNTAX',
            symptom: 's',
            rootCause: 'r',
            regressionTestRelPath: 'blank.test.mjs',
            firstFailureEvidenceRelPath: '.audit/first-failure-t-notes.json',
            fixPassEvidenceRelPath: '.audit/verify-pass-t-notes.json',
            regressionVerifyCmd: process.execPath,
            regressionVerifyArgs: ['--check', 'notes.mjs'],
          }),
        /LESSON_SYNTAX_CHECK_NOT_EXECUTION/,
      );

      // 追加限制后旧验证结论自动失效，重验前拒绝交付
      amendOnePageContract({
        projectDir: proj,
        taskId: 't-notes',
        additionalRequest: '原来的数据一定保留',
      });
      assert.equal(evaluateTaskDelivery({ projectDir: proj, taskId: 't-notes' }).code, 'DELIVERY_STALE_VERIFY_PASS_SUPERSEDED_BY_AMENDMENT');
      freezeAndVerifyCandidate({ projectDir: proj, taskId: 't-notes', verifyCmd: process.execPath, verifyArgs: ['--test', 'blank.test.mjs'] });
      assert.equal(evaluateTaskDelivery({ projectDir: proj, taskId: 't-notes' }).ok, true);

      // 干净无 .audit 副本重新引入旧错并只跑 smoke.test.mjs -> 依然被仓库回归门禁拦截！
      const cleanCopy = join(sb, 'clean-copy');
      cpSync(proj, cleanCopy, { recursive: true, filter: (s) => !s.includes('.audit') });
      writeFileSync(join(cleanCopy, 'notes.mjs'), 'export const filter = (a) => a;\n', 'utf8');
      generateOnePageContract({ projectDir: cleanCopy, taskId: 'next-clean', plainRequest: '调整导出提示文案' });
      const cleanRes = freezeAndVerifyCandidate({
        projectDir: cleanCopy,
        taskId: 'next-clean',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'smoke.test.mjs'],
      });
      assert.equal(cleanRes.ok, false);
      assert.equal(cleanRes.code, 'MANDATORY_REGRESSION_FAILED');

      // 自动验收与失败退回返工闭环
      let fixedInCycle = false;
      const autoRes = runAutonomousTaskCycle({
        projectDir: cleanCopy,
        taskId: 'auto-fix-clean',
        plainRequest: '修复回归：恢复过滤空标题并保留非空标题',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'blank.test.mjs'],
        adjacentVerifyArgs: ['--test', 'smoke.test.mjs'],
        onReworkRequired: () => {
          fixedInCycle = true;
          writeFileSync(join(cleanCopy, 'notes.mjs'), 'export const filter = (a) => [...new Set(a.filter((x) => x.trim()))];\n', 'utf8');
        },
      });
      assert.equal(fixedInCycle, true);
      assert.equal(autoRes.ok, true);
      assert.equal(autoRes.bossBriefLines.length, 2);

      // A1/A2 新增回归：1) 只跑简单非空用例覆盖不了多条需求与多端；2) 主测/相邻/最后重测失败立即废止旧合格；3) 回归清单缺文件报错；4) 旧同名文件缺预期哈希或回执不盲判完成；5) 受限动作事前核权；6) 交互账本真实计数
      const projA1 = join(sb, 'a1-binding-proj');
      mkdirSync(projA1, { recursive: true });
      writeFileSync(join(projA1, 'export.mjs'), 'export function out(a) { return a; }\n', 'utf8');
      writeFileSync(
        join(projA1, 'basic.test.mjs'),
        `import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { out } from './export.mjs';\ntest('nonempty input works', () => assert.deepEqual(out(['A']), ['A']));\n`,
        'utf8',
      );
      const underCovered = runAutonomousTaskCycle({
        projectDir: projA1,
        taskId: 'a1-under',
        plainRequest: '修复安卓和网页版笔记导出，过滤空白标题，不能重复导出，不得改动原笔记',
        verifyCmd: process.execPath,
        verifyArgs: ['--test', 'basic.test.mjs'],
      });
      assert.equal(underCovered.ok, false, '只跑简单非空用例且缺双端证据严禁判整单合格');
      assert.notEqual(underCovered.code, 'DELIVERY_QUALIFIED');

      const permPreBlock = runAutonomousTaskCycle({
        projectDir: projA1,
        taskId: 'a2-perm-pre',
        plainRequest: '执行受限发布脚本',
        verifyCmd: process.execPath,
        verifyArgs: ['-e', "require('node:fs').writeFileSync('.audit/should-not-run.log','ran')"],
        requiredPermissions: ['prod-deploy'],
        grantedPermissions: [],
      });
      assert.equal(permPreBlock.code, 'PERMISSION_GAP_UNVERIFIED');
      assert.equal(existsSync(join(projA1, '.audit', 'should-not-run.log')), false, '受限缺权动作必须在执行前拦截');

      const cliInteract = runEngineCli(['record-interaction', proj, '--task-id', 't-notes', '--kind', 'tech_question', '--detail', '模拟一次追问']);
      assert.equal(cliInteract.status, 0);
      const delivAfterInteract = evaluateTaskDelivery({ projectDir: proj, taskId: 't-notes' });
      assert.equal(delivAfterInteract.ok, true);
      assert.equal(delivAfterInteract.metrics.midTaskTechQuestions, 1, '交互次数必须从事件账本真实统计，不得写死 0');
      assert.equal(delivAfterInteract.metrics.bossAmendmentCount, 1);
    } finally {
      rmSync(sb, { recursive: true, force: true });
    }
  });
});
