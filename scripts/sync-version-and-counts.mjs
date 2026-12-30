import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  APPROVED_MANIFEST_NAME,
  KIT_ROOT_DIR,
  MANIFEST_DIR_NAME,
  PLUGIN_DIR_NAME,
  isMainEntry,
  parseCliArgs,
} from './lib/kit-utils.mjs';
import { syncDocsManual } from './sync-docs-manual.mjs';
import { exportWebPromptBundle } from './install-universal.mjs';

function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function writePreservingEol(absPath, content, forceLf = true) {
  const normalized = forceLf ? content.replace(/\r\n/g, '\n') : content;
  writeFileSync(absPath, normalized, 'utf8');
}

function readTextIfExists(absPath) {
  return existsSync(absPath) ? readFileSync(absPath, 'utf8') : null;
}

function applyIfChanged(absPath, nextText, { forceLf = true, updated = [], rel = absPath } = {}) {
  const prevText = readTextIfExists(absPath);
  if (prevText === null) return false;
  const finalText = forceLf ? nextText.replace(/\r\n/g, '\n') : nextText;
  if (finalText === prevText) return false;
  writePreservingEol(absPath, finalText, forceLf);
  updated.push(rel);
  return true;
}

/**
 * 在计算核心插件树指纹之前，将 package.json.version 同步进核心插件内部受管文件（纯 LF）。
 */
export function syncCorePluginVersion({ kitRoot = KIT_ROOT_DIR, version, prevVersion = '' } = {}) {
  const root = resolve(kitRoot);
  const pluginDir = join(root, PLUGIN_DIR_NAME, 'mengren-master-studio');
  const updated = [];

  const pluginJsonPath = join(pluginDir, 'plugin.json');
  if (existsSync(pluginJsonPath)) {
    const doc = JSON.parse(readFileSync(pluginJsonPath, 'utf8'));
    const oldVer = prevVersion || doc.version || '';
    let changed = false;
    if (doc.version !== version) {
      doc.version = version;
      changed = true;
    }
    if (typeof doc.description === 'string') {
      let nextDesc = doc.description.replace(/(本土化的\s*)v\d+\.\d+\.\d+/, `$1v${version}`);
      if (oldVer && oldVer !== version) {
        nextDesc = nextDesc.replace(new RegExp(`\\bv${escapeRegExp(oldVer)}\\b`, 'g'), `v${version}`);
      }
      if (nextDesc !== doc.description) {
        doc.description = nextDesc;
        changed = true;
      }
    }
    if (changed) {
      applyIfChanged(pluginJsonPath, JSON.stringify(doc, null, 2) + '\n', {
        forceLf: true,
        updated,
        rel: `${PLUGIN_DIR_NAME}/mengren-master-studio/plugin.json`,
      });
    }
  }

  const coreAgentsPath = join(pluginDir, 'rules', 'AGENTS.md');
  const coreAgents = readTextIfExists(coreAgentsPath);
  if (coreAgents !== null) {
    const nextAgents = coreAgents.replace(
      /^(#\s*猛人大师研发工坊\s*·\s*)v\d+\.\d+\.\d+(\s+全自动总调度宪章)/m,
      `$1v${version}$2`,
    );
    applyIfChanged(coreAgentsPath, nextAgents, {
      forceLf: true,
      updated,
      rel: `${PLUGIN_DIR_NAME}/mengren-master-studio/rules/AGENTS.md`,
    });
  }

  const coreVersionedMds = [
    'README.md',
    'agents/pstack-qa-monkey.md',
    'skills/pstack-handoff/SKILL.md',
    'skills/pstack-mode/SKILL.md',
    'skills/pstack-verify-builder/SKILL.md',
  ];
  for (const subRel of coreVersionedMds) {
    const abs = join(pluginDir, ...subRel.split('/'));
    const raw = readTextIfExists(abs);
    if (raw === null) continue;
    let next = raw
      .replace(/(^description:[^\n]*[（(])v\d+\.\d+\.\d+/m, `$1v${version}`)
      .replace(/(^#[^\n]*·\s*)v\d+\.\d+\.\d+/m, `$1v${version}`)
      .replace(/(演进为\s*\*\*)v\d+\.\d+\.\d+/g, `$1v${version}`)
      .replace(/(^##\s*)v\d+\.\d+\.\d+(\s+核心机制)/m, `$1v${version}$2`);
    if (prevVersion && prevVersion !== version) {
      next = next.replace(new RegExp(`(?<![0-9.])v${escapeRegExp(prevVersion)}(?![0-9.])`, 'g'), `v${version}`);
    }
    applyIfChanged(abs, next, {
      forceLf: true,
      updated,
      rel: `${PLUGIN_DIR_NAME}/mengren-master-studio/${subRel}`,
    });
  }

  return { ok: true, version, updated };
}

function detectExistingCurrentRefs(root, { prevVersion = '', prevShortId = '' } = {}) {
  const versions = new Set();
  const shortIds = new Set();
  const addVer = (v) => {
    if (typeof v === 'string' && /^\d+\.\d+\.\d+$/.test(v.trim())) versions.add(v.trim());
  };
  const addShort = (s) => {
    if (typeof s === 'string' && /^[0-9a-f]{12}$/i.test(s.trim())) shortIds.add(s.trim().toLowerCase());
  };
  addVer(prevVersion);
  addShort(prevShortId);

  const pluginJsonTxt = readTextIfExists(join(root, PLUGIN_DIR_NAME, 'mengren-master-studio', 'plugin.json'));
  if (pluginJsonTxt) {
    try {
      addVer(JSON.parse(pluginJsonTxt).version);
    } catch {}
  }
  const readmeTxt = readTextIfExists(join(root, 'README.md'));
  if (readmeTxt) {
    const rm = readmeTxt.match(
      /(?:当前正式版本|当前本地候选版本)\*\*：\*\*`v(\d+\.\d+\.\d+)[^`]*核心基线 `([0-9a-f]{12})`/,
    );
    if (rm) {
      addVer(rm[1]);
      addShort(rm[2]);
    }
  }
  const guideTxt = readTextIfExists(join(root, '00-先读我-快速开始与目录导览.md'));
  if (guideTxt) {
    const gm = guideTxt.match(/^#[^\n]*（v(\d+\.\d+\.\d+)[^\n]*核心基线 `([0-9a-f]{12})`）/m);
    if (gm) {
      addVer(gm[1]);
      addShort(gm[2]);
    }
  }
  const htmlTxt = readTextIfExists(
    join(root, '04-安装指南与方法论传授手册', '一图看懂-AI大师独立接管体系实战手册.html'),
  );
  if (htmlTxt) {
    const hm = htmlTxt.match(/AI 大师一站式手册 · v(\d+\.\d+\.\d+) \(基线 ([0-9a-f]{12})\)/);
    if (hm) {
      addVer(hm[1]);
      addShort(hm[2]);
    }
  }
  return { prevVersions: [...versions], prevShortIds: [...shortIds] };
}

function replaceVersionAndBaselineInDoc(
  text,
  {
    version,
    prevVersions = [],
    shortId,
    prevShortIds = [],
    pluginTreeSha256,
    prevTreeSha,
    engineSha256,
    prevEngineSha,
    fileCount,
    officialTestCount,
  },
) {
  let out = text;

  for (const pv of prevVersions) {
    if (!pv || pv === version) continue;
    const pvEsc = escapeRegExp(pv);
    out = out.replace(new RegExp(`(?<![0-9.])v${pvEsc}(?![0-9.])`, 'g'), `v${version}`);
    out = out.replace(new RegExp(`(?<=\`)${pvEsc}(?=\`)`, 'g'), version);
  }

  for (const ps of prevShortIds) {
    if (!ps || !shortId || ps === shortId) continue;
    out = out.replace(new RegExp(`\\b${escapeRegExp(ps)}\\b`, 'g'), shortId);
  }
  if (prevTreeSha && pluginTreeSha256 && prevTreeSha !== pluginTreeSha256) {
    out = out.replace(new RegExp(`\\b${escapeRegExp(prevTreeSha)}\\b`, 'g'), pluginTreeSha256);
  }
  if (prevEngineSha && engineSha256 && prevEngineSha !== engineSha256) {
    out = out.replace(new RegExp(`\\b${escapeRegExp(prevEngineSha)}\\b`, 'g'), engineSha256);
  }

  if (Number.isFinite(fileCount) && fileCount > 0) {
    out = out.replace(/(校验核心插件\s*)\d+(\s*文件纯\s*LF)/g, `$1${fileCount}$2`);
    out = out.replace(/(核心插件包（\*\*)\d+(\s*文件\*\*，基线)/g, `$1${fileCount}$2`);
    out = out.replace(/(共\s*\*\*)\d+(\s*个纯\s*LF\s*文件\*\*)/g, `$1${fileCount}$2`);
    out = out.replace(/(基线\s*(?:<code>)?[0-9a-f]{12}(?:<\/code>)?\s*·\s*)\d+(\s*文件纯\s*LF)/g, `$1${fileCount}$2`);
    out = out.replace(
      /(核心基线\s*(?:<code>|`)?[0-9a-f]{12}(?:<\/code>|`)?\s*·\s*)\d+(\s*文件纯\s*LF)/g,
      `$1${fileCount}$2`,
    );
  }

  if (Number.isFinite(officialTestCount) && officialTestCount > 0) {
    const pair = `${officialTestCount}/${officialTestCount}`;
    out = out.replace(/(跑完\s*)\d+\/\d+(\s*官方全量回归)/g, `$1${pair}$2`);
    out = out.replace(/(跑通\s*(?:<strong>)?)\d+\/\d+((?:<\/strong>)?\s*官方全量回归)/g, `$1${pair}$2`);
    out = out.replace(/(官方全量回归[（(])\d+\/\d+([）)])/g, `$1${pair}$2`);
    out = out.replace(/(·\s*)\d+\/\d+(\s*(?:官方)?回归)/g, `$1${pair}$2`);
    out = out.replace(/(\*\*)\d+\/\d+(\*\*\s*官方回归)/g, `$1${pair}$2`);
    out = out.replace(/(61文件\s*)\d+\/\d+/g, `$1${pair}`);
    out = out.replace(/(看着\s*)\d+(\s*项官方测试)/g, `$1${officialTestCount}$2`);
  }

  return out;
}

/**
 * 将唯一真源（package.json.version + approved-plugin-files-sha256.json）同步到全仓全部受管文件
 * （不触碰历史 CHANGELOG.md 与历史版本对比条目）。
 */
export function syncOuterVersionAndCounts({
  kitRoot = KIT_ROOT_DIR,
  version,
  prevVersion = '',
  shortId = '',
  prevShortId = '',
  pluginTreeSha256 = '',
  prevTreeSha = '',
  engineSha256 = '',
  prevEngineSha = '',
  fileCount = 0,
  officialTestCount = 0,
  syncExports = true,
  syncDocs = true,
} = {}) {
  const root = resolve(kitRoot);
  const pkgPath = join(root, 'package.json');
  const manifestPath = join(root, MANIFEST_DIR_NAME, APPROVED_MANIFEST_NAME);
  const pkg = existsSync(pkgPath) ? JSON.parse(readFileSync(pkgPath, 'utf8')) : {};
  const manifest = existsSync(manifestPath) ? JSON.parse(readFileSync(manifestPath, 'utf8')) : {};

  const effVersion = version || String(pkg.version || '0.0.0');
  const effShortId = shortId || String(manifest.shortId || String(manifest.pluginTreeSha256 || '').slice(0, 12));
  const effTreeSha = pluginTreeSha256 || String(manifest.pluginTreeSha256 || '');
  const effEngineSha = engineSha256 || String(manifest.engineSha256 || '');
  const effFileCount = Number(fileCount || manifest.fileCount || 0);
  const effTestCount = Number(officialTestCount || manifest.officialTestCount || 0);

  const updated = [];
  const detected = detectExistingCurrentRefs(root, { prevVersion, prevShortId });
  const ctx = {
    version: effVersion,
    prevVersions: detected.prevVersions,
    shortId: effShortId,
    prevShortIds: detected.prevShortIds,
    pluginTreeSha256: effTreeSha,
    prevTreeSha,
    engineSha256: effEngineSha,
    prevEngineSha,
    fileCount: effFileCount,
    officialTestCount: effTestCount,
  };

  if (existsSync(pkgPath) && typeof pkg.description === 'string') {
    let nextDesc = pkg.description.replace(/(研发体系\s*)v\d+\.\d+\.\d+/, `$1v${effVersion}`);
    for (const pv of detected.prevVersions) {
      if (pv && pv !== effVersion) {
        nextDesc = nextDesc.replace(new RegExp(`(?<![0-9.])v${escapeRegExp(pv)}(?![0-9.])`, 'g'), `v${effVersion}`);
      }
    }
    if (nextDesc !== pkg.description) {
      pkg.description = nextDesc;
      applyIfChanged(pkgPath, JSON.stringify(pkg, null, 2) + '\n', { forceLf: true, updated, rel: 'package.json' });
    }
  }

  const resolveRootRel = '02-全局自动化配套层/tools/studio-resolve-root.mjs';
  const resolveRootAbs = join(root, resolveRootRel);
  const resolveRootTxt = readTextIfExists(resolveRootAbs);
  if (resolveRootTxt !== null) {
    const nextTxt = resolveRootTxt.replace(/(return\s+['"])v\d+\.\d+\.\d+(['"];\s*)$/m, `$1v${effVersion}$2`);
    applyIfChanged(resolveRootAbs, nextTxt, { forceLf: true, updated, rel: resolveRootRel });
  }

  const lifecycleRel = '02-全局自动化配套层/rules/studio-lifecycle-and-bootstrap.md';
  const lifecycleAbs = join(root, lifecycleRel);
  const lifecycleTxt = readTextIfExists(lifecycleAbs);
  if (lifecycleTxt !== null) {
    let nextTxt = lifecycleTxt
      .replace(/^(#[^\n]*（)v\d+\.\d+\.\d+(）)/m, `$1v${effVersion}$2`)
      .replace(/(`mengren-master-studio`（)v\d+\.\d+\.\d+/g, `$1v${effVersion}`);
    nextTxt = replaceVersionAndBaselineInDoc(nextTxt, ctx);
    applyIfChanged(lifecycleAbs, nextTxt, { forceLf: true, updated, rel: lifecycleRel });
  }

  const batRel = '一键安装.bat';
  const batAbs = join(root, batRel);
  const batTxt = readTextIfExists(batAbs);
  if (batTxt !== null) {
    const nextBat = batTxt.replace(/(跨电脑一键安装向导\s*\()v\d+\.\d+\.\d+(\))/, `$1v${effVersion}$2`);
    applyIfChanged(batAbs, nextBat, { forceLf: false, updated, rel: batRel });
  }

  const syncMultiBatRel = '一键同步全部AI软件.bat';
  const syncMultiBatAbs = join(root, syncMultiBatRel);
  const syncMultiBatTxt = readTextIfExists(syncMultiBatAbs);
  if (syncMultiBatTxt !== null) {
    const nextMultiBat = syncMultiBatTxt.replace(
      /(全平台多\s*AI\s*软件一键同步向导\s*\()v\d+\.\d+\.\d+(\))/,
      `$1v${effVersion}$2`,
    );
    applyIfChanged(syncMultiBatAbs, nextMultiBat, { forceLf: false, updated, rel: syncMultiBatRel });
  }

  const managedDocs = [
    '00-先读我-快速开始与目录导览.md',
    'README.md',
    '04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html',
    '04-安装指南与方法论传授手册/核心方法论与设计原理-分享讲义.md',
    '04-安装指南与方法论传授手册/跨电脑与跨AI工具部署教程.md',
    '05-校验清单与安全声明/隐私脱敏与已知边界声明.md',
    '.agents/rules/studio-governance.md',
    '.agents/skills/verify-mengren-ai-master-studio/SKILL.md',
  ];

  for (const rel of managedDocs) {
    const abs = join(root, rel);
    const txt = readTextIfExists(abs);
    if (txt === null) continue;
    let nextTxt = replaceVersionAndBaselineInDoc(txt, ctx);
    if (rel === '04-安装指南与方法论传授手册/一图看懂-AI大师独立接管体系实战手册.html') {
      nextTxt = nextTxt
        .replace(/(<title>[^<]*（)v\d+\.\d+\.\d+(）<\/title>)/, `$1v${effVersion}$2`)
        .replace(/(AI 大师一站式手册 · )v\d+\.\d+\.\d+( \(基线 )[0-9a-f]{12}(\))/, `$1v${effVersion}$2${effShortId}$3`);
    }
    if (rel === 'README.md') {
      nextTxt = nextTxt.replace(
        /((?:当前正式版本|当前本地候选版本)\*\*：\*\*`)v\d+\.\d+\.\d+(（[^`]*核心基线 `)[0-9a-f]{12}(`)/,
        `$1v${effVersion}$2${effShortId}$3`,
      );
    }
    if (rel === '00-先读我-快速开始与目录导览.md') {
      nextTxt = nextTxt.replace(
        /^(#[^\n]*（)v\d+\.\d+\.\d+([^\n]*核心基线 `)[0-9a-f]{12}(`）)/m,
        `$1v${effVersion}$2${effShortId}$3`,
      );
    }
    applyIfChanged(abs, nextTxt, { forceLf: true, updated, rel });
  }

  const projJsonRel = '.agents/studio-project.json';
  const projJsonAbs = join(root, projJsonRel);
  if (existsSync(projJsonAbs) && effShortId) {
    try {
      const pdoc = JSON.parse(readFileSync(projJsonAbs, 'utf8'));
      if (pdoc && typeof pdoc === 'object' && pdoc.studioVersion !== effShortId) {
        pdoc.studioVersion = effShortId;
        applyIfChanged(projJsonAbs, JSON.stringify(pdoc, null, 2) + '\n', { forceLf: true, updated, rel: projJsonRel });
      }
    } catch {}
  }

  if (syncExports) {
    const pluginDir = join(root, PLUGIN_DIR_NAME, 'mengren-master-studio');
    const exportsDir = join(root, 'exports');
    if (existsSync(join(pluginDir, 'plugin.json')) && existsSync(join(pluginDir, 'rules', 'AGENTS.md'))) {
      exportWebPromptBundle({ sourceRoot: pluginDir, outDir: exportsDir, version: effVersion });
      for (const expRel of [
        'exports/deepseek-master-studio.md',
        'exports/kimi-master-studio.md',
        'exports/mengren-master-studio-web-prompt.md',
      ]) {
        const expAbs = join(root, expRel);
        const raw = readTextIfExists(expAbs);
        if (raw !== null && raw.includes('\r')) {
          writeFileSync(expAbs, raw.replace(/\r\n/g, '\n'), 'utf8');
        }
        updated.push(expRel);
      }
    }
  }

  if (syncDocs) {
    const manualAbs = join(root, '04-安装指南与方法论传授手册', '一图看懂-AI大师独立接管体系实战手册.html');
    if (existsSync(manualAbs)) {
      const syncRes = syncDocsManual({ kitRoot: root });
      if (syncRes.ok) updated.push('docs/index.html');
    }
  }

  return {
    ok: true,
    version: effVersion,
    shortId: effShortId,
    fileCount: effFileCount,
    officialTestCount: effTestCount,
    updated: [...new Set(updated)],
  };
}

if (isMainEntry(import.meta.url)) {
  const { flags } = parseCliArgs(process.argv.slice(2), {
    allowedFlags: ['root', 'prev-version', 'prev-short-id'],
    valueFlags: ['root', 'prev-version', 'prev-short-id'],
  });
  const kitRoot = flags.root ? resolve(flags.root) : KIT_ROOT_DIR;
  const pkg = JSON.parse(readFileSync(join(kitRoot, 'package.json'), 'utf8'));
  const manifestPath = join(kitRoot, MANIFEST_DIR_NAME, APPROVED_MANIFEST_NAME);
  const prev = existsSync(manifestPath) ? JSON.parse(readFileSync(manifestPath, 'utf8')) : {};
  const coreRes = syncCorePluginVersion({
    kitRoot,
    version: pkg.version,
    prevVersion: flags['prev-version'] || prev.version || '',
  });
  const outerRes = syncOuterVersionAndCounts({
    kitRoot,
    version: pkg.version,
    prevVersion: flags['prev-version'] || prev.version || '',
    prevShortId: flags['prev-short-id'] || prev.shortId || '',
    prevTreeSha: prev.pluginTreeSha256 || '',
    prevEngineSha: prev.engineSha256 || '',
  });
  process.stdout.write(JSON.stringify({ ok: true, core: coreRes, outer: outerRes }, null, 2) + '\n');
}
