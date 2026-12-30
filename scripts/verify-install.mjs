import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { deflateSync } from 'node:zlib';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  computeTreeSha,
  CORE_MICROKERNEL_MJS_RE,
  countActiveHostPreToolUseHooks,
  DELEGATABLE_PLUGIN_HOOK_FILES,
  DELIVERY_GATE_HOOK_KEY_NAME,
  EXPECTED_ENGINE_SHA,
  EXPECTED_OFFICIAL_TEST_COUNT,
  EXPECTED_PLUGIN_FILE_COUNT,
  EXPECTED_TREE_SHA,
  hasValidGlobalDeliveryPreToolUse,
  HOOK_KEY_NAME,
  isCliArgError,
  isMainEntry,
  hashInstalledPluginFile,
  loadApprovedManifest,
  parseCliArgs,
  PATH_ADAPTABLE_FILES,
  resolveKitPaths,
  runDeliveryGatePreToolSelfTest,
  runGuardSelfTest,
  sha256File,
  walkOfficialFiles,
} from './lib/kit-utils.mjs';

const THIS_FILE = fileURLToPath(import.meta.url);
const KIT_ROOT = resolve(dirname(THIS_FILE), '..');

function buildVerifyRichPng(width = 240, height = 240) {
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
      raw[p] = ((x * 5 + y * 3) ^ (x >> 2)) & 255;
      raw[p + 1] = ((x * 7 + y * 11) ^ (y >> 1)) & 255;
      raw[p + 2] = ((x * 13 + y * 17) ^ ((x + y) >> 2)) & 255;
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

export function parseNodeTestSummary(output) {
  const getNum = (key) => {
    let last = null;
    for (const m of String(output || '').matchAll(new RegExp(`^(?:#|ℹ)\\s+${key}\\s+(\\d+)`, 'gm'))) {
      last = Number(m[1]);
    }
    return last ?? 0;
  };
  return {
    tests: getNum('tests'),
    pass: getNum('pass'),
    fail: getNum('fail'),
    cancelled: getNum('cancelled'),
    skipped: getNum('skipped'),
    todo: getNum('todo'),
  };
}

const YAML_BLOCK_SCALAR_RE = /^[|>](?:\d+[+-]?|[+-]\d*)?$/;

export function extractTapFailureDetails(output, { maxItems = 5, spawnError = null, signal = null, stderr = '' } = {}) {
  const lines = String(output || '').split(/\r?\n/);
  const leafDetails = [];
  const suiteDetails = [];
  const seenLeaf = new Set();
  const seenSuite = new Set();
  for (let i = 0; i < lines.length; i++) {
    const m = /^\s*not ok\s+\d+\s*-\s*(.+)$/.exec(lines[i]);
    if (!m) continue;
    const caseName = m[1].trim();
    let errText = '';
    let codeText = '';
    let failType = '';
    let inYaml = false;
    let yamlIndent = -1;
    for (let j = i + 1; j < Math.min(lines.length, i + 120); j++) {
      const line = lines[j];
      const trimmed = line.trim();
      if (!inYaml) {
        if (/^(?:ok|not ok)\s+\d+\b/.test(trimmed) || /^1\.\.\d+/.test(trimmed) || /^#\s*tests\s+\d+/.test(trimmed)) {
          break;
        }
        if (trimmed === '---') {
          inYaml = true;
          yamlIndent = line.search(/\S/);
        }
        continue;
      }
      if (!trimmed) continue;
      const lineIndent = line.search(/\S/);
      if (trimmed === '...' && lineIndent <= yamlIndent) break;
      if (lineIndent < yamlIndent) break;
      if (lineIndent > yamlIndent) continue;
      const errM = /^error:\s*(.*)$/.exec(trimmed);
      if (errM) {
        const val = errM[1].trim();
        if (YAML_BLOCK_SCALAR_RE.test(val)) {
          const parts = [];
          let k = j + 1;
          for (; k < Math.min(lines.length, j + 40); k++) {
            const sub = lines[k];
            const subTrim = sub.trim();
            if (!subTrim) continue;
            const subIndent = sub.search(/\S/);
            if (subIndent <= yamlIndent) break;
            if (parts.join(' ').length < 220) parts.push(subTrim);
          }
          errText = parts.join(' ').slice(0, 220);
          j = k - 1;
        } else {
          errText = val.replace(/^['"]|['"]$/g, '').slice(0, 220);
        }
        continue;
      }
      const codeM = /^code:\s*['"]?([^'"]+)['"]?\s*$/.exec(trimmed);
      if (codeM && !codeText) codeText = codeM[1].trim();
      const ftM = /^failureType:\s*['"]?([^'"]+)['"]?\s*$/.exec(trimmed);
      if (ftM && !failType) failType = ftM[1].trim();
    }
    const meta = [errText, codeText ? `code=${codeText}` : '', !errText && failType ? `type=${failType}` : '']
      .filter(Boolean)
      .join(' | ');
    const entry = (meta ? `${caseName} => ${meta}` : caseName).slice(0, 320);
    if (failType === 'subtestsFailed') {
      if (!seenSuite.has(entry) && suiteDetails.length < maxItems) {
        seenSuite.add(entry);
        suiteDetails.push(entry);
      }
    } else if (!seenLeaf.has(entry) && leafDetails.length < maxItems) {
      seenLeaf.add(entry);
      leafDetails.push(entry);
    }
  }
  const details = leafDetails.length > 0 ? [...leafDetails] : [...suiteDetails];
  if (spawnError && details.length < maxItems) {
    details.push(`spawnError=${String(spawnError.message || spawnError).slice(0, 240)}`);
  }
  if (signal && details.length < maxItems) {
    details.push(`signal=${String(signal)}`);
  }
  if (details.length === 0 && stderr) {
    const cleanTail = String(stderr).trim().slice(-320);
    if (cleanTail) details.push(`stderrTail=${cleanTail}`);
  }
  return details.slice(0, maxItems);
}

function invokeSessionHook(hookScriptPath, workspaceDir) {
  const run = spawnSync(process.execPath, [hookScriptPath], {
    input: JSON.stringify({ workspacePaths: [workspaceDir], conversationId: 'portable-self-test' }),
    encoding: 'utf8',
    env: { ...process.env, STUDIO_HOOK_DISABLE_LOG: '1' },
    timeout: 30000,
  });
  let parsed = null;
  try {
    parsed = JSON.parse((run.stdout || '').trim());
  } catch {}
  const msg = parsed?.injectSteps?.[0]?.systemMessage?.systemMessage || '';
  return { status: run.status, msg, stderr: run.stderr || '' };
}

export function runVerification({ kitRoot = KIT_ROOT, targetHome, skipOfficialTests = false } = {}) {
  const paths = resolveKitPaths({ kitRoot, targetHome });
  const errors = [];
  const checks = {};

  if (!existsSync(paths.targetPluginDir)) {
    return {
      ok: false,
      homeDir: paths.homeDir,
      targetPluginDir: paths.targetPluginDir,
      errors: [`INSTALLED_PLUGIN_NOT_FOUND:${paths.targetPluginDir}`],
      checks,
    };
  }

  let installState = null;
  if (existsSync(paths.installStatePath)) {
    try {
      installState = JSON.parse(readFileSync(paths.installStatePath, 'utf8'));
    } catch {}
  }
  const preToolUseConsolidated = Boolean(installState?.preToolUseConsolidated);
  let hasActiveGlobalPreToolUse = false;
  if (existsSync(paths.hooksPath)) {
    try {
      const gh = JSON.parse(readFileSync(paths.hooksPath, 'utf8'));
      hasActiveGlobalPreToolUse = hasValidGlobalDeliveryPreToolUse(gh);
    } catch {}
  }
  if (preToolUseConsolidated && !hasActiveGlobalPreToolUse) {
    errors.push('INVALID_OR_EMPTY_GLOBAL_PRE_TOOL_USE');
  }

  const approved = loadApprovedManifest(paths.srcManifestPath);
  const rawInstalledFiles = walkOfficialFiles(paths.targetPluginDir, paths.targetPluginDir, {}, false);
  const preservedMap =
    installState?.preservedPluginEntries &&
    typeof installState.preservedPluginEntries === 'object' &&
    !Array.isArray(installState.preservedPluginEntries)
      ? installState.preservedPluginEntries
      : {};
  const preservedUserFiles = [];
  const preservedUserModifiedFiles = [];
  const installedFiles = {};
  const hashOpts = { srcPluginDir: paths.srcPluginDir, preToolUseConsolidated, hasActiveGlobalPreToolUse };

  for (const [rel, rawSha] of Object.entries(rawInstalledFiles)) {
    const absPath = join(paths.targetPluginDir, ...rel.split('/'));
    const preserved = preservedMap[rel];
    const isRegularFile = existsSync(absPath) && !lstatSync(absPath).isSymbolicLink();
    if (preserved && isRegularFile && rawSha === preserved.sha256) {
      if (preserved.kind === 'user_added' && !Object.prototype.hasOwnProperty.call(approved.files, rel)) {
        preservedUserFiles.push(rel);
        continue;
      }
      if (
        preserved.kind === 'user_modified' &&
        Object.prototype.hasOwnProperty.call(approved.files, rel) &&
        !CORE_MICROKERNEL_MJS_RE.test(rel)
      ) {
        preservedUserModifiedFiles.push(rel);
        installedFiles[rel] = approved.files[rel];
        continue;
      }
    }
    if (readFileSync(absPath).includes(13)) {
      errors.push(`CRLF_FOUND:${rel}`);
    }
    if (PATH_ADAPTABLE_FILES.has(rel) || Object.prototype.hasOwnProperty.call(DELEGATABLE_PLUGIN_HOOK_FILES, rel)) {
      installedFiles[rel] = hashInstalledPluginFile(absPath, rel, paths.targetPluginDir, hashOpts);
    } else {
      installedFiles[rel] = rawSha;
    }
  }
  const fileCount = Object.keys(installedFiles).length;
  const treeSha = computeTreeSha(installedFiles);
  const engineSha = installedFiles['skills/pstack-mode/scripts/studio-engine.mjs'];

  if (fileCount !== EXPECTED_PLUGIN_FILE_COUNT) {
    errors.push(`PLUGIN_FILE_COUNT_MISMATCH:expected=${EXPECTED_PLUGIN_FILE_COUNT},actual=${fileCount}`);
  }
  if (engineSha !== EXPECTED_ENGINE_SHA) {
    errors.push(`ENGINE_SHA_MISMATCH:expected=${EXPECTED_ENGINE_SHA},actual=${engineSha}`);
  }

  let matchedCoreFiles = 0;
  for (const [rel, expectedSha] of Object.entries(approved.files)) {
    if (installedFiles[rel] !== expectedSha) {
      errors.push(`PLUGIN_FILE_HASH_MISMATCH:${rel}`);
    } else {
      matchedCoreFiles++;
    }
  }
  if (treeSha !== EXPECTED_TREE_SHA) {
    errors.push(`PLUGIN_TREE_SHA_MISMATCH:expected=${EXPECTED_TREE_SHA},actual=${treeSha}`);
  }

  const nestedHooksPath = join(paths.targetPluginDir, 'hooks', 'hooks.json');
  const guardPath = join(paths.targetPluginDir, 'hooks', 'studio-pre-tool-guard.mjs');
  let nestedHookPortable = false;
  try {
    const nestedObj = JSON.parse(readFileSync(nestedHooksPath, 'utf8'));
    if (preToolUseConsolidated) {
      nestedHookPortable =
        nestedObj?._delegatedTo === 'global:mengren-studio-delivery-gate' &&
        Array.isArray(nestedObj?.hooks?.PreToolUse) &&
        nestedObj.hooks.PreToolUse.length === 0;
    } else {
      const cmd = nestedObj?.hooks?.PreToolUse?.[0]?.hooks?.[0]?.command || '';
      nestedHookPortable = cmd.includes('${CLAUDE_PLUGIN_ROOT}') && cmd.includes('studio-pre-tool-guard.mjs');
    }
  } catch {}
  if (!nestedHookPortable) {
    errors.push('NESTED_HOOKS_JSON_NOT_PORTABLE');
  }

  const preToolCountInfo = countActiveHostPreToolUseHooks({
    hooksPath: paths.hooksPath,
    targetPluginDir: paths.targetPluginDir,
    studioOnly: true,
  });
  const preToolConsolidationOk = preToolUseConsolidated ? preToolCountInfo.total === 1 : preToolCountInfo.total >= 1;
  if (!preToolConsolidationOk) {
    errors.push(
      `PRE_TOOL_USE_CONSOLIDATION_MISMATCH:expected=${preToolUseConsolidated ? 1 : '>=1'},actual=${preToolCountInfo.total}`,
    );
  }

  checks.pluginIntegrity = {
    ok: errors.length === 0,
    fileCount,
    pluginTreeSha256: treeSha,
    engineSha256: engineSha,
    matchedCoreFiles,
    nestedHookPortable,
    preToolUseConsolidated,
    activeStudioPreToolUseCount: preToolCountInfo.total,
    preservedUserFiles,
    preservedUserModifiedFiles,
  };
  checks.preToolUseConsolidation = {
    ok: preToolConsolidationOk,
    consolidated: preToolUseConsolidated,
    studioPreToolCount: preToolCountInfo.total,
    globalCommands: preToolCountInfo.globalCommands,
    pluginRootCommands: preToolCountInfo.pluginRootCommands,
    pluginNestedCommands: preToolCountInfo.pluginNestedCommands,
  };

  const guardRes = runGuardSelfTest(guardPath);
  if (!guardRes.ok) errors.push('PRE_TOOL_GUARD_SELF_TEST_FAILED');
  checks.preToolGuard = guardRes;

  const hookScript = join(paths.toolsDir, 'studio-session-start-hook.mjs');
  const deliveryGateScript = join(paths.toolsDir, 'studio-delivery-gate-hook.mjs');
  const probesScript = join(paths.toolsDir, 'studio-probes.mjs');
  const bootstrapScript = join(paths.toolsDir, 'studio-project-bootstrap.mjs');
  const lifecycleRule = join(paths.rulesDir, 'studio-lifecycle-and-bootstrap.md');
  const gateEntryScript = join(paths.targetPluginDir, 'skills', 'pstack-mode', 'hooks', 'gate-entry.mjs');
  const hooksJsonExists = existsSync(paths.hooksPath);
  let hasHookEntry = false;
  let hasDeliveryGateEntry = false;
  if (hooksJsonExists) {
    try {
      const h = JSON.parse(readFileSync(paths.hooksPath, 'utf8'));
      hasHookEntry = Boolean(h?.[HOOK_KEY_NAME]?.SessionStart?.length);
      const dg = h?.[DELIVERY_GATE_HOOK_KEY_NAME];
      hasDeliveryGateEntry = Boolean(
        hasValidGlobalDeliveryPreToolUse(h) && dg?.PostToolUse?.length && dg?.Stop?.length,
      );
    } catch {}
  }
  if (!existsSync(hookScript)) errors.push('MISSING_SESSION_START_HOOK_SCRIPT');
  if (!existsSync(deliveryGateScript)) errors.push('MISSING_DELIVERY_GATE_HOOK_SCRIPT');
  if (!existsSync(probesScript)) errors.push('MISSING_STUDIO_PROBES_SCRIPT');
  if (!existsSync(bootstrapScript)) errors.push('MISSING_PROJECT_BOOTSTRAP_SCRIPT');
  if (!existsSync(lifecycleRule)) errors.push('MISSING_LIFECYCLE_RULE');
  if (!existsSync(gateEntryScript)) errors.push('MISSING_MICROKERNEL_GATE_ENTRY');
  if (!hasHookEntry) errors.push('MISSING_GLOBAL_HOOKS_JSON_ENTRY');
  if (!hasDeliveryGateEntry) errors.push('MISSING_DELIVERY_GATE_HOOKS_JSON_ENTRY');

  const deliveryPreToolRes = existsSync(deliveryGateScript)
    ? runDeliveryGatePreToolSelfTest(deliveryGateScript)
    : { ok: false, forcePushBlocked: false, rmHomeBlocked: false, readOnlyAllowed: false };
  if (!deliveryPreToolRes.ok) errors.push('DELIVERY_GATE_PRE_TOOL_SELF_TEST_FAILED');
  checks.deliveryGatePreToolSelfTest = deliveryPreToolRes;

  const probesOwnedRec = installState?.ownedConfigFiles?.['tools/studio-probes.mjs'] || null;
  const probesPreservedUserModified = Boolean(
    probesOwnedRec &&
    (probesOwnedRec.owned === false || probesOwnedRec.userModified === true) &&
    existsSync(probesScript) &&
    !lstatSync(probesScript).isSymbolicLink() &&
    probesOwnedRec.sha256 &&
    sha256File(probesScript) === probesOwnedRec.sha256,
  );
  const probesCheckTarget = probesPreservedUserModified
    ? join(paths.srcGlobalDir, 'tools', 'studio-probes.mjs')
    : probesScript;

  const probesSyntaxOk =
    existsSync(probesCheckTarget) &&
    spawnSync(process.execPath, ['--check', probesCheckTarget], { encoding: 'utf8', timeout: 30000 }).status === 0;
  let probesExportsOk = false;
  if (probesSyntaxOk) {
    const expRun = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `const m = await import(${JSON.stringify(pathToFileURL(probesCheckTarget).href)}); process.stdout.write(JSON.stringify({ ok: typeof m.verifyGuiSnapshotSync === 'function' && typeof m.captureAndVerifyGuiEvidence === 'function' }));`,
      ],
      { encoding: 'utf8', timeout: 30000 },
    );
    try {
      probesExportsOk = expRun.status === 0 && JSON.parse((expRun.stdout || '').trim()).ok === true;
    } catch {}
  }
  let gateLoadsMicrokernelOk = false;
  if (existsSync(deliveryGateScript) && existsSync(gateEntryScript)) {
    const gateCheck = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `const m = await import(${JSON.stringify(pathToFileURL(deliveryGateScript).href)}); const modeRoot = m.resolveModeRoot(); process.stdout.write(JSON.stringify({ modeRoot, hasGateFns: typeof m.evaluatePreToolGate === 'function' && typeof m.evaluatePostToolGate === 'function' && typeof m.evaluateStopGate === 'function' }));`,
      ],
      { encoding: 'utf8', timeout: 30000 },
    );
    try {
      const parsed = JSON.parse((gateCheck.stdout || '').trim());
      const expectedModeRoot = resolve(paths.targetPluginDir, 'skills', 'pstack-mode');
      gateLoadsMicrokernelOk =
        gateCheck.status === 0 &&
        parsed.hasGateFns === true &&
        resolve(parsed.modeRoot || '').toLowerCase() === expectedModeRoot.toLowerCase();
    } catch {}
  }
  if (!probesSyntaxOk || !probesExportsOk) errors.push('STUDIO_PROBES_VERIFICATION_FAILED');
  if (!gateLoadsMicrokernelOk) errors.push('DELIVERY_GATE_MICROKERNEL_LOAD_FAILED');
  checks.probesAndMicrokernel = {
    ok: probesSyntaxOk && probesExportsOk && gateLoadsMicrokernelOk,
    probesScriptExists: existsSync(probesScript),
    probesPreservedUserModified,
    probesSyntaxOk,
    probesExportsOk,
    gateEntryExists: existsSync(gateEntryScript),
    gateLoadsMicrokernelOk,
  };

  const sandboxBase = mkdtempSync(join(tmpdir(), 'studio-kit-verify-'));
  const fakeProject = join(sandboxBase, 'demo-app');
  try {
    mkdirSync(fakeProject, { recursive: true });
    writeFileSync(
      join(fakeProject, 'package.json'),
      JSON.stringify({ name: 'demo-app', version: '1.0.0', scripts: { test: 'node --version' } }, null, 2) + '\n',
      'utf8',
    );

    const beforeInit = invokeSessionHook(hookScript, fakeProject);
    const autoInitDetected = beforeInit.status === 0 && beforeInit.msg.includes('[Studio Auto-Init Required]');
    if (!autoInitDetected) errors.push('SESSION_HOOK_AUTO_INIT_DETECT_FAILED');

    const initRun = spawnSync(process.execPath, [bootstrapScript, '--init', fakeProject], {
      encoding: 'utf8',
      timeout: 30000,
    });
    const verifyProjRun = spawnSync(process.execPath, [bootstrapScript, '--verify', fakeProject], {
      encoding: 'utf8',
      timeout: 30000,
    });
    const bootstrapOk = initRun.status === 0 && verifyProjRun.status === 0;
    if (!bootstrapOk) errors.push('PROJECT_BOOTSTRAP_INIT_OR_VERIFY_FAILED');

    const afterInit = invokeSessionHook(hookScript, fakeProject);
    const loadedDetected =
      afterInit.status === 0 &&
      afterInit.msg.includes('[Studio Context Loaded]') &&
      afterInit.msg.includes('检查点: 无');
    if (!loadedDetected) errors.push('SESSION_HOOK_LOADED_CONTEXT_FAILED');

    const cpDir = join(fakeProject, '.audit', 'checkpoints');
    mkdirSync(cpDir, { recursive: true });
    const latestCpPath = join(cpDir, 'latest.json');
    writeFileSync(
      latestCpPath,
      JSON.stringify(
        {
          schema: 3,
          taskId: 'task-demo-cp',
          phase: 'in_progress',
          generation: 2,
          unverified: ['REQ-2'],
          pendingEffects: [],
          nextStep: '继续验证入口 token=SECRET_SHOULD_NOT_LEAK',
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    const cpInProgress = invokeSessionHook(hookScript, fakeProject);
    const cpInProgressOk =
      cpInProgress.status === 0 &&
      cpInProgress.msg.includes('未完结断点') &&
      cpInProgress.msg.includes('task-demo-cp') &&
      !cpInProgress.msg.includes('SECRET_SHOULD_NOT_LEAK');
    if (!cpInProgressOk) errors.push('SESSION_HOOK_IN_PROGRESS_CHECKPOINT_FAILED');

    writeFileSync(
      latestCpPath,
      JSON.stringify(
        {
          schema: 3,
          taskId: 'task-demo-done',
          phase: 'completed',
          generation: 3,
          unverified: [],
          pendingEffects: [],
          nextStep: '',
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    const cpDone = invokeSessionHook(hookScript, fakeProject);
    const cpDoneOk = cpDone.status === 0 && cpDone.msg.includes('已完结（无需续跑）');
    if (!cpDoneOk) errors.push('SESSION_HOOK_COMPLETED_CHECKPOINT_FAILED');

    writeFileSync(latestCpPath, '{broken json', 'utf8');
    const cpCorrupt = invokeSessionHook(hookScript, fakeProject);
    const cpCorruptOk = cpCorrupt.status === 0 && cpCorrupt.msg.includes('[Checkpoint Corrupt]');
    if (!cpCorruptOk) errors.push('SESSION_HOOK_CORRUPT_CHECKPOINT_FAILED');

    checks.globalAutomationAndCheckpoints = {
      ok: autoInitDetected && bootstrapOk && loadedDetected && cpInProgressOk && cpDoneOk && cpCorruptOk,
      autoInitDetected,
      bootstrapOk,
      loadedDetected,
      cpInProgressOk,
      cpDoneOk,
      cpCorruptOk,
    };

    const gateEnv = {
      ...process.env,
      STUDIO_HOOK_DISABLE_LOG: '1',
      STUDIO_GATE_STATE_DIR: join(sandboxBase, 'gate-states'),
    };
    const callGate = (event, payload) => {
      const r = spawnSync(process.execPath, [deliveryGateScript, '--event', event], {
        input: JSON.stringify(payload),
        encoding: 'utf8',
        env: gateEnv,
        timeout: 30000,
      });
      let parsedOut = {};
      try {
        parsedOut = JSON.parse((r.stdout || '{}').trim() || '{}');
      } catch {
        parsedOut = { __parseError: true, rawStdout: (r.stdout || '').slice(0, 200) };
      }
      return { status: r.status, out: parsedOut };
    };
    const tauriProj = join(sandboxBase, 'tauri-demo');
    mkdirSync(join(tauriProj, 'src-tauri'), { recursive: true });
    mkdirSync(join(tauriProj, 'scripts'), { recursive: true });
    writeFileSync(join(tauriProj, 'src-tauri', 'tauri.conf.json'), '{"productName":"demo"}\n', 'utf8');
    const verifyShotB64 = buildVerifyRichPng(240, 240).toString('base64');
    writeFileSync(
      join(tauriProj, 'scripts', 'e2e-robot.mjs'),
      [
        "import { mkdirSync, writeFileSync } from 'node:fs';",
        "import { join, resolve } from 'node:path';",
        "const auditDir = resolve(join(process.cwd(), '.audit'));",
        "const shotRel = '.audit/e2e-desktop-pass.png';",
        "const reportPath = resolve(join(auditDir, 'e2e-desktop-report.json'));",
        'mkdirSync(auditDir, { recursive: true });',
        `writeFileSync(resolve(join(process.cwd(), shotRel)), Buffer.from(${JSON.stringify(verifyShotB64)}, 'base64'));`,
        'const report = {',
        '  schema: 1,',
        "  platform: 'desktop',",
        "  scope: 'full-accept',",
        '  startedAt: new Date().toISOString(),',
        '  finishedAt: new Date().toISOString(),',
        '  runtimeEvidence: {',
        "    entryScript: 'scripts/e2e-robot.mjs',",
        '    cliInvocations: 1,',
        '    realSubprocessesExecuted: 1,',
        '    sandboxVerified: true,',
        '    windowVisible: true,',
        '  },',
        '  screenshots: [shotRel],',
        "  contentIntegrity: { checkedCount: 2, garbledCount: 0, samples: ['桌面主界面正常', '菜单状态正常'] },",
        "  cases: [{ id: 'desktop-smoke', command: 'node scripts/e2e-robot.mjs', status: 'PASS', durationMs: 12, screenshot: shotRel, renderedText: '桌面主界面正常' }],",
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
    writeFileSync(
      join(tauriProj, 'package.json'),
      JSON.stringify(
        {
          name: 'tauri-demo',
          scripts: {
            test: 'node -e "process.exit(0)"',
            'verify:accept': 'node scripts/e2e-robot.mjs',
            'verify:accept:desktop': 'node scripts/e2e-robot.mjs',
          },
        },
        null,
        2,
      ),
      'utf8',
    );
    const bareCargo = callGate('pre-tool', {
      workspacePaths: [tauriProj],
      toolCall: { name: 'run_command', args: { CommandLine: 'cargo build --release' } },
    });
    const bareCargoBlocked = bareCargo.status === 0 && bareCargo.out?.decision === 'deny';
    const jsArrowNotBlocked =
      callGate('pre-tool', {
        workspacePaths: [tauriProj],
        toolCall: {
          name: 'run_command',
          args: { CommandLine: 'node -e "arr.map(x => x + 1); console.log(\'runtime-verify\')"' },
        },
      }).out?.decision === 'allow';
    const tamperBlocked =
      callGate('pre-tool', {
        workspacePaths: [tauriProj],
        toolCall: { name: 'write_file', args: { Path: join(tauriProj, '.audit', 'delivery-qualified-t1.json') } },
      }).out?.decision === 'deny';
    callGate('post-tool', {
      workspacePaths: [tauriProj],
      conversationId: 'verify-parent-conv',
      toolCall: { name: 'edit_file', args: { Path: join(tauriProj, 'src-tauri', 'lib.rs') } },
    });
    callGate('post-tool', {
      workspacePaths: [tauriProj],
      conversationId: 'verify-parent-conv',
      toolCall: { name: 'run_command', args: { CommandLine: 'npx tauri build --no-bundle' } },
    });
    const bgSuspendAllowed =
      Object.keys(
        callGate('stop', {
          workspacePaths: [tauriProj],
          conversationId: 'verify-parent-conv',
          terminationReason: 'NO_TOOL_CALL',
          fullyIdle: false,
          lastAssistantMessage: '后台验证仍在运行，完成后通知。',
        }).out || {},
      ).length === 0;
    const desktopCopyBlocked =
      callGate('pre-tool', {
        workspacePaths: [tauriProj],
        toolCall: {
          name: 'run_command',
          args: { CommandLine: 'Copy-Item target/release/demo.exe $env:USERPROFILE\\Desktop\\demo.exe' },
        },
      }).out?.decision === 'deny';
    const stopRes = callGate('stop', {
      workspacePaths: [tauriProj],
      conversationId: 'verify-parent-conv',
      terminationReason: 'NO_TOOL_CALL',
      fullyIdle: true,
    }).out;
    const stopBlocked = stopRes?.decision === 'continue';
    const separationOfPowersBlocked = stopBlocked && String(stopRes?.reason || '').includes('pstack-qa-monkey');
    callGate('post-tool', {
      workspacePaths: [tauriProj],
      conversationId: 'verify-parent-conv',
      toolCall: { name: 'invoke_subagent', args: { TypeName: 'pstack-qa-monkey' } },
      toolResponse: { conversationId: 'verify-child-qa-conv' },
    });
    const subagentStopExempt =
      Object.keys(
        callGate('stop', {
          workspacePaths: [tauriProj],
          conversationId: 'verify-child-qa-conv',
          terminationReason: 'NO_TOOL_CALL',
          fullyIdle: true,
        }).out || {},
      ).length === 0;
    const receiptPath = join(tauriProj, '.audit', 'runtime-verify-full-accept-desktop.json');
    const generalReceiptPath = join(tauriProj, '.audit', 'runtime-verify-full-accept.json');
    const cargoFakeRun = spawnSync(
      process.execPath,
      [
        deliveryGateScript,
        '--run-verified',
        '--scope',
        'full-accept',
        '--platform',
        'desktop',
        '--project',
        tauriProj,
        '--',
        'cargo',
        'test',
      ],
      { encoding: 'utf8', env: gateEnv, timeout: 30000 },
    );
    const unitTestFakeBlocked =
      cargoFakeRun.status !== 0 &&
      `${cargoFakeRun.stdout || ''}\n${cargoFakeRun.stderr || ''}`.includes('UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY') &&
      !existsSync(receiptPath) &&
      !existsSync(generalReceiptPath);
    const inlineFakeRun = spawnSync(
      process.execPath,
      [
        deliveryGateScript,
        '--run-verified',
        '--scope',
        'full-accept',
        '--platform',
        'desktop',
        '--project',
        tauriProj,
        '--',
        'node',
        '-e',
        'console.log("OK")',
      ],
      { encoding: 'utf8', env: gateEnv, timeout: 30000 },
    );
    const inlineEvalFakeBlocked =
      inlineFakeRun.status !== 0 &&
      `${inlineFakeRun.stdout || ''}\n${inlineFakeRun.stderr || ''}`.includes('UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY') &&
      !existsSync(receiptPath) &&
      !existsSync(generalReceiptPath);
    const verifiedRun = spawnSync(
      process.execPath,
      [
        deliveryGateScript,
        '--run-verified',
        '--scope',
        'full-accept',
        '--platform',
        'desktop',
        '--project',
        tauriProj,
        '--',
        'npm',
        'run',
        'verify:accept',
      ],
      { encoding: 'utf8', env: gateEnv, timeout: 60000 },
    );
    let verifiedSchema5Issued = false;
    if (verifiedRun.status === 0 && existsSync(receiptPath)) {
      try {
        const receiptDoc = JSON.parse(readFileSync(receiptPath, 'utf8'));
        verifiedSchema5Issued =
          receiptDoc.schema === 5 &&
          receiptDoc.ok === true &&
          receiptDoc.surfaceKind === 'gui' &&
          receiptDoc.visualEvidence?.required === true &&
          receiptDoc.visualEvidence?.ok === true &&
          receiptDoc.visualEvidence?.passingCount >= 1 &&
          receiptDoc.qaAudit?.ok === true &&
          receiptDoc.qaAudit?.violationCount === 0 &&
          Array.isArray(receiptDoc.qaReportPaths) &&
          receiptDoc.qaReportPaths.length > 0;
      } catch {}
    }
    const desktopCopyAllowedAfterVerify =
      verifiedSchema5Issued &&
      callGate('pre-tool', {
        workspacePaths: [tauriProj],
        toolCall: {
          name: 'run_command',
          args: { CommandLine: 'Copy-Item target/release/demo.exe $env:USERPROFILE\\Desktop\\demo.exe' },
        },
      }).out?.decision === 'allow';
    callGate('post-tool', {
      workspacePaths: [tauriProj],
      conversationId: 'verify-parent-conv',
      toolCall: { name: 'manage_task', args: { Action: 'kill', TaskId: 'bg-task-1' } },
    });
    const desktopCopyBlockedAfterKill =
      callGate('pre-tool', {
        workspacePaths: [tauriProj],
        toolCall: {
          name: 'run_command',
          args: { CommandLine: 'Copy-Item target/release/demo.exe $env:USERPROFILE\\Desktop\\demo.exe' },
        },
      }).out?.decision === 'deny';
    const afterKillStop = callGate('stop', {
      workspacePaths: [tauriProj],
      conversationId: 'verify-parent-conv',
      terminationReason: 'NO_TOOL_CALL',
      fullyIdle: true,
    }).out;
    const killInvalidatesReceipt =
      verifiedSchema5Issued &&
      desktopCopyBlockedAfterKill &&
      afterKillStop?.decision === 'continue' &&
      /VERIFY_ABORTED_BY_KILL|RECEIPT_INVALIDATED_BY_ABORT/.test(String(afterKillStop?.reason || ''));
    const pureQaProj = join(sandboxBase, 'pure-qa-demo');
    mkdirSync(pureQaProj, { recursive: true });
    writeFileSync(join(pureQaProj, 'package.json'), '{"name":"pure-qa-demo"}\n', 'utf8');
    const pureQaAllowed =
      Object.keys(
        callGate('stop', { workspacePaths: [pureQaProj], terminationReason: 'NO_TOOL_CALL', fullyIdle: true }).out ||
          {},
      ).length === 0;
    const gateOk =
      bareCargoBlocked &&
      jsArrowNotBlocked &&
      tamperBlocked &&
      bgSuspendAllowed &&
      desktopCopyBlocked &&
      stopBlocked &&
      separationOfPowersBlocked &&
      subagentStopExempt &&
      unitTestFakeBlocked &&
      inlineEvalFakeBlocked &&
      verifiedSchema5Issued &&
      desktopCopyAllowedAfterVerify &&
      desktopCopyBlockedAfterKill &&
      killInvalidatesReceipt &&
      pureQaAllowed;
    if (!gateOk) errors.push('DELIVERY_GATE_HOOK_SELF_TEST_FAILED');
    checks.deliveryGateHooks = {
      ok: gateOk,
      bareCargoBlocked,
      jsArrowNotBlocked,
      tamperBlocked,
      bgSuspendAllowed,
      desktopCopyBlocked,
      stopBlocked,
      separationOfPowersBlocked,
      subagentStopExempt,
      unitTestFakeBlocked,
      inlineEvalFakeBlocked,
      verifiedSchema5Issued,
      desktopCopyAllowedAfterVerify,
      desktopCopyBlockedAfterKill,
      killInvalidatesReceipt,
      pureQaAllowed,
    };
  } finally {
    rmSync(sandboxBase, { recursive: true, force: true });
  }

  if (!skipOfficialTests) {
    process.stderr.write(
      `[verify] 正在运行 ${EXPECTED_OFFICIAL_TEST_COUNT}+ 项官方全量回归矩阵（毕业回归 + 安全/多语言/CLI/联接 + 反假绿 4.0 全栈视觉/零乱码 + 原生多端/Cargo Workspace + 自治微内核与标准探针 + 五大确定性状态机正反红队回归，预计 2~3 分钟）...\n`,
    );
    const cleanEnv = { ...process.env };
    delete cleanEnv.NODE_TEST_CONTEXT;
    const testsDir = join(paths.targetPluginDir, 'tests');
    const orderedBase = [
      'a3-graduation-matrix.test.mjs',
      'studio-e2e-drill.test.mjs',
      'v1-1-access-fixes.test.mjs',
      'anti-fake-green.test.mjs',
      'v1-6-native-workspace.test.mjs',
    ];
    const discovered = existsSync(testsDir)
      ? readdirSync(testsDir)
          .filter((f) => f.endsWith('.test.mjs'))
          .sort()
      : [];
    const testFiles = [
      ...orderedBase.filter((f) => discovered.includes(f)),
      ...discovered.filter((f) => !orderedBase.includes(f)),
    ].map((f) => join(testsDir, f));
    const testRun = spawnSync(process.execPath, ['--test', '--test-reporter=tap', ...testFiles], {
      cwd: paths.targetPluginDir,
      env: cleanEnv,
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
      timeout: 420000,
    });
    const combined = `${testRun.stdout || ''}\n${testRun.stderr || ''}`;
    const summary = parseNodeTestSummary(combined);
    const officialOk =
      testRun.status === 0 &&
      summary.pass >= EXPECTED_OFFICIAL_TEST_COUNT &&
      summary.fail === 0 &&
      summary.skipped === 0 &&
      summary.todo === 0 &&
      summary.cancelled === 0;
    const failedDetails = officialOk
      ? []
      : extractTapFailureDetails(combined, {
          maxItems: 5,
          spawnError: testRun.error || null,
          signal: testRun.signal || null,
          stderr: testRun.stderr || '',
        });
    if (!officialOk) {
      const suffix = failedDetails.length > 0 ? ` | failed=${JSON.stringify(failedDetails)}` : '';
      errors.push(`OFFICIAL_TESTS_FAILED:${JSON.stringify(summary)}${suffix}`);
    }
    checks.officialRegressionTests = {
      ok: officialOk,
      exitCode: testRun.status,
      ...(testRun.signal ? { signal: testRun.signal } : {}),
      ...(testRun.error ? { spawnError: String(testRun.error.message || testRun.error) } : {}),
      ...summary,
      ...(officialOk ? {} : { failedDetails }),
    };
  } else {
    checks.officialRegressionTests = { skippedByFlag: true };
  }

  return {
    ok: errors.length === 0,
    homeDir: paths.homeDir,
    targetPluginDir: paths.targetPluginDir,
    errors,
    checks,
  };
}

const VERIFY_ALLOWED_FLAGS = ['target-home', 'home', 'skip-tests'];

if (isMainEntry(import.meta.url)) {
  try {
    const { flags, targetHome } = parseCliArgs(process.argv.slice(2), VERIFY_ALLOWED_FLAGS);
    const res = runVerification({
      kitRoot: KIT_ROOT,
      targetHome: targetHome || flags['target-home'],
      skipOfficialTests: Boolean(flags['skip-tests']),
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exit(1);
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
