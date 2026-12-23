import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const GEMINI_CONFIG_DIR = resolve(THIS_DIR, '..');
const FORMAL_ENGINE_PATH = join(
  GEMINI_CONFIG_DIR,
  'plugins',
  'mengren-master-studio',
  'skills',
  'pstack-mode',
  'scripts',
  'studio-engine.mjs',
);

const FORBIDDEN_PATH_RE = /(?:^|[\\/])(?:private|private-signing|secrets|\.ssh|\.gnupg)(?:$|[\\/])/i;
const IGNORED_SCAN_DIRS = new Set([
  '.git',
  '.audit',
  '.agents',
  'node_modules',
  'target',
  '.venv',
  'venv',
  'dist',
  'build',
  'out',
  '__pycache__',
  '.dart_tool',
  '.tools',
  '.next',
  '.nuxt',
  'private',
  'private-signing',
  'secrets',
]);

function assertNotForbiddenPath(p) {
  if (FORBIDDEN_PATH_RE.test(String(p || ''))) {
    throw new Error(`FORBIDDEN_SENSITIVE_PATH_ACCESS:${p}`);
  }
}

function safeReadText(p, maxBytes = 65536) {
  assertNotForbiddenPath(p);
  if (!existsSync(p)) return '';
  const st = statSync(p);
  if (!st.isFile()) return '';
  return readFileSync(p, 'utf8').slice(0, maxBytes);
}

function safeListTop(dir) {
  assertNotForbiddenPath(dir);
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true })
    .filter((ent) => !IGNORED_SCAN_DIRS.has(ent.name) && !FORBIDDEN_PATH_RE.test(ent.name))
    .map((ent) => ({ name: ent.name, isDir: ent.isDirectory() }));
}

function makeSlug(name) {
  const ascii = String(name || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  if (ascii) return ascii;
  let hash = 0;
  for (const ch of String(name || 'project')) {
    hash = (hash * 31 + ch.codePointAt(0)) >>> 0;
  }
  return `project-${hash.toString(16).slice(0, 8)}`;
}

function detectGitInfo(root) {
  const gitMarker = join(root, '.git');
  if (!existsSync(gitMarker)) return { isGit: false, branch: null, head: null, dirtyTrackedCount: 0 };
  const branch = (spawnSync('git', ['-C', root, 'rev-parse', '--abbrev-ref', 'HEAD'], { encoding: 'utf8' }).stdout || '').trim();
  const head = (spawnSync('git', ['-C', root, 'rev-parse', '--short', 'HEAD'], { encoding: 'utf8' }).stdout || '').trim();
  const stOut = (spawnSync('git', ['-C', root, 'status', '--short', '--untracked-files=no'], { encoding: 'utf8' }).stdout || '').trim();
  const dirtyLines = stOut ? stOut.split(/\r?\n/).filter(Boolean) : [];
  return { isGit: true, branch, head, dirtyTrackedCount: dirtyLines.length };
}

function detectExistingVerifySkills(root) {
  const skillsDir = join(root, '.agents', 'skills');
  if (!existsSync(skillsDir)) return [];
  const found = [];
  for (const ent of readdirSync(skillsDir, { withFileTypes: true })) {
    if (ent.isDirectory() && ent.name.startsWith('verify-') && existsSync(join(skillsDir, ent.name, 'SKILL.md'))) {
      found.push({
        name: ent.name,
        skillMdRel: `.agents/skills/${ent.name}/SKILL.md`,
        featureMapRel: existsSync(join(skillsDir, ent.name, 'features', 'README.md'))
          ? `.agents/skills/${ent.name}/features/README.md`
          : null,
      });
    }
  }
  return found;
}

export function inspectProject(projectDir, overrides = {}) {
  const root = resolve(projectDir);
  assertNotForbiddenPath(root);
  if (!existsSync(root)) throw new Error(`PROJECT_DIR_NOT_FOUND:${root}`);

  const topAll = readdirSync(root, { withFileTypes: true }).filter((e) => !FORBIDDEN_PATH_RE.test(e.name));
  const topNames = new Set(topAll.map((x) => x.name));
  const top = safeListTop(root);
  const dirName = basename(root);
  const slug = overrides.slug || makeSlug(dirName);
  const displayName = overrides.displayName || dirName;

  const techStack = [];
  const platforms = [];
  const entrypoints = [];
  const testCommands = [];
  const buildCommands = [];
  const candidateBuildCommands = [];
  const releaseCommands = [];
  const verifyCommands = [];
  const fullAcceptCommands = [];
  const fullAcceptByPlatform = { desktop: [], android: [], web: [], server: [] };
  const moduleMap = [];
  const sensitiveBoundaries = [];

  const pushFullAcceptByPlat = (entry, hint = '') => {
    if (!fullAcceptCommands.includes(entry)) fullAcceptCommands.push(entry);
    const s = `${entry} ${hint}`.toLowerCase();
    const hits = [];
    if (/(?:android|mobile|apk)/.test(s)) hits.push('android');
    if (/(?:desktop|windows|tauri|electron)/.test(s)) hits.push('desktop');
    if (/(?:\bweb\b|browser)/.test(s)) hits.push('web');
    if (/(?:\bserver\b|backend)/.test(s)) hits.push('server');
    if (hits.length === 1 && !fullAcceptByPlatform[hits[0]].includes(entry)) {
      fullAcceptByPlatform[hits[0]].push(entry);
    }
  };

  if (topNames.has('package.json')) {
    try {
      const pkg = JSON.parse(safeReadText(join(root, 'package.json')));
      techStack.push('Node.js / JavaScript');
      if (
        pkg.devDependencies?.typescript ||
        pkg.dependencies?.typescript ||
        existsSync(join(root, 'tsconfig.json')) ||
        existsSync(join(root, 'app', 'tsconfig.json'))
      ) {
        techStack.push('TypeScript');
      }
      if (pkg.scripts?.test) testCommands.push('npm test');
      if (pkg.scripts?.typecheck) verifyCommands.push('npm run typecheck');
      if (pkg.scripts?.lint) verifyCommands.push('npm run lint');
      if (pkg.scripts?.build) buildCommands.push('npm run build');
      if (pkg.scripts?.['verify:gate']) verifyCommands.push('npm run verify:gate');
      if (pkg.scripts?.['verify:doctor']) verifyCommands.push('npm run verify:doctor');
      for (const [sName, sVal] of Object.entries(pkg.scripts || {})) {
        const valStr = String(sVal || '');
        if (/^(?:release(?::\S+)?|deploy(?::\S+)?|publish(?::\S+)?|build:release)$/i.test(sName)) {
          releaseCommands.push(`npm run ${sName}`);
        }
        if (
          /^(?:build:(?:test|debug|dev|candidate|local)|tauri:dev)$/i.test(sName) ||
          (/^build\b/i.test(sName) && /(?:--no-bundle|--debug|--test)/i.test(valStr))
        ) {
          candidateBuildCommands.push(`npm run ${sName}`);
        }
        if (
          /^(?:verify:(?:accept|full|all|e2e|robot|android|desktop|web|server)(?::\S+)?|robot:(?:desktop|android|mobile|web|server|all|full)|test:(?:e2e|accept|full|all)(?::\S+)?|accept(?::\S+)?|e2e(?::full|:all|:robot|:desktop|:android|:web|:server)?)$/i.test(sName) ||
          /e2e-robot|accept-robot/i.test(valStr)
        ) {
          pushFullAcceptByPlat(`npm run ${sName}`, valStr);
        }
      }
      if (pkg.main) entrypoints.push(pkg.main);
    } catch {}
  }

  for (const relScript of ['release.sh', 'scripts/release.sh', 'scripts/release.ps1', 'scripts/deploy.sh', 'scripts/deploy-prod.sh']) {
    if (existsSync(join(root, relScript))) releaseCommands.push(relScript);
  }
  const scriptsDir = join(root, 'scripts');
  if (existsSync(scriptsDir)) {
    try {
      for (const f of readdirSync(scriptsDir)) {
        if (/^(?:e2e-robot|full-e2e|accept-robot)(?:-(?:desktop|android|mobile|web|server))?\.(?:mjs|js|ts|py|sh|ps1)$/i.test(f)) {
          pushFullAcceptByPlat(`scripts/${f}`);
        }
      }
    } catch {}
  }

  if (topNames.has('Cargo.toml')) {
    techStack.push('Rust (Cargo)');
    testCommands.push('cargo test');
    verifyCommands.push('cargo clippy --all-targets -- -D warnings');
    buildCommands.push('cargo build');
    entrypoints.push('Cargo.toml');
  }

  if (topNames.has('pubspec.yaml') || (topNames.has('app') && existsSync(join(root, 'app', 'pubspec.yaml')))) {
    techStack.push('Flutter / Dart');
    platforms.push('Desktop', 'Mobile');
    if (existsSync(join(root, 'scripts', 'flutter.ps1'))) {
      verifyCommands.push('.\\scripts\\flutter.ps1 analyze');
      testCommands.push('.\\scripts\\flutter.ps1 test');
      buildCommands.push('.\\scripts\\flutter.ps1 build windows --release');
    } else {
      verifyCommands.push('flutter analyze');
      testCommands.push('flutter test');
    }
    if (existsSync(join(root, 'app', 'lib', 'main.dart'))) entrypoints.push('app/lib/main.dart');
    else if (existsSync(join(root, 'lib', 'main.dart'))) entrypoints.push('lib/main.dart');
  }

  if (
    existsSync(join(root, 'src-tauri')) ||
    (topNames.has('app') && existsSync(join(root, 'app', 'src-tauri')))
  ) {
    techStack.push('Tauri (Rust + WebView)');
    platforms.push('Windows', 'macOS/Linux');
    candidateBuildCommands.push('npx tauri build --no-bundle');
    if (existsSync(join(root, 'app', 'src', 'main.ts'))) entrypoints.push('app/src/main.ts');
    if (existsSync(join(root, 'app', 'src-tauri', 'src', 'lib.rs'))) entrypoints.push('app/src-tauri/src/lib.rs');
  }

  if (topNames.has('requirements.txt') || topNames.has('pyproject.toml') || topNames.has('main.py')) {
    techStack.push('Python');
    const winVenv = join(root, '.venv', 'Scripts', 'python.exe');
    const posixVenv = join(root, '.venv', 'bin', 'python');
    const pyCmd = existsSync(winVenv)
      ? '.venv\\Scripts\\python.exe'
      : existsSync(posixVenv)
        ? '.venv/bin/python'
        : 'python';
    if (existsSync(join(root, 'tests', 'conftest.py')) || existsSync(join(root, 'pytest.ini'))) {
      testCommands.push(`${pyCmd} -m pytest -q`);
    } else if (existsSync(join(root, 'tests'))) {
      testCommands.push(`${pyCmd} -m unittest discover -s tests`);
    }
    if (existsSync(join(root, 'main.py'))) entrypoints.push('main.py');
    if (existsSync(join(root, 'app', 'main.py'))) entrypoints.push('app/main.py');
    if (existsSync(join(root, 'build.py'))) buildCommands.push(`${pyCmd} build.py`);
  }

  if (topNames.has('go.mod')) {
    techStack.push('Go');
    testCommands.push('go test ./...');
    verifyCommands.push('go vet ./...');
    buildCommands.push('go build ./...');
    entrypoints.push('go.mod');
  }

  if (topNames.has('pom.xml') || topNames.has('build.gradle') || topNames.has('build.gradle.kts')) {
    techStack.push('Java / JVM');
    if (topNames.has('pom.xml')) testCommands.push('mvn test');
    else testCommands.push('./gradlew test');
  }

  if (topNames.has('manifest.json') && existsSync(join(root, 'src'))) {
    techStack.push('Browser / Obsidian Plugin');
    entrypoints.push('manifest.json');
  }

  if (!platforms.length) {
    platforms.push(process.platform === 'win32' ? 'Windows' : process.platform === 'darwin' ? 'macOS' : 'Linux');
  }

  if (topAll.some((e) => e.isDirectory() && /^(?:private|private-signing|secrets)$/i.test(e.name))) {
    sensitiveBoundaries.push('检测到敏感子目录（private / private-signing / secrets），严禁在未授权扫描、快照或外部共享中读取或导出');
  }

  for (const item of top) {
    if (item.isDir) moduleMap.push(item.name + '/');
  }

  const ruleFiles = ['AGENTS.md', 'CLAUDE.md', 'GEMINI.md'].filter((f) => topNames.has(f));
  const existingVerifySkills = detectExistingVerifySkills(root);
  const git = detectGitInfo(root);

  return {
    schema: 1,
    projectName: displayName,
    slug,
    rootDir: root,
    techStack: overrides.techStack || [...new Set(techStack)],
    platforms: overrides.platforms || [...new Set(platforms)],
    git,
    existingRuleFiles: ruleFiles,
    moduleMap: overrides.moduleMap || moduleMap,
    entrypoints: overrides.entrypoints || [...new Set(entrypoints)],
    commands: {
      build: overrides.buildCommands || [...new Set(buildCommands)],
      candidateBuild: overrides.candidateBuildCommands || [...new Set(candidateBuildCommands)],
      release: overrides.releaseCommands || [...new Set(releaseCommands)],
      test: overrides.testCommands || [...new Set(testCommands)],
      verify: overrides.verifyCommands || [...new Set(verifyCommands)],
      fullAccept: overrides.fullAcceptCommands || [...new Set(fullAcceptCommands)],
      fullAcceptByPlatform: overrides.fullAcceptByPlatform || fullAcceptByPlatform,
    },
    sensitiveBoundaries: overrides.sensitiveBoundaries || sensitiveBoundaries,
    releaseBoundaries: overrides.releaseBoundaries || [],
    existingVerifySkills,
    initialized: existsSync(join(root, '.agents', 'studio-project.json')),
    hasAuditDir: existsSync(join(root, '.audit')),
    hasLessonsIndex: existsSync(join(root, '.audit', 'lessons-regression-index.json')),
  };
}

function ensureGitLocalExclude(root) {
  const gitDir = join(root, '.git');
  if (!existsSync(gitDir) || !statSync(gitDir).isDirectory()) return { updated: false, reason: 'NOT_GIT_DIR' };
  const gitignoreText = safeReadText(join(root, '.gitignore'));
  const excludePath = join(gitDir, 'info', 'exclude');
  mkdirSync(join(gitDir, 'info'), { recursive: true });
  const cur = existsSync(excludePath) ? readFileSync(excludePath, 'utf8') : '';
  const needed = [];
  if (!/(?:^|\n)\.audit\/?(?:\r?\n|$)/.test(gitignoreText) && !/(?:^|\n)\.audit\/?(?:\r?\n|$)/.test(cur)) {
    needed.push('.audit/');
  }
  if (needed.length === 0) return { updated: false, reason: 'ALREADY_EXCLUDED' };
  const prefix = cur && !cur.endsWith('\n') ? '\n' : '';
  const block = `${prefix}\n# Master Studio local runtime audit ledgers (kept out of git commits)\n${needed.join('\n')}\n`;
  writeFileSync(excludePath, cur + block, 'utf8');
  return { updated: true, added: needed };
}

export function bootstrapProject(projectDir, overrides = {}) {
  const info = inspectProject(projectDir, overrides);
  const root = info.rootDir;
  const actions = [];

  mkdirSync(join(root, '.agents', 'rules'), { recursive: true });
  mkdirSync(join(root, '.audit'), { recursive: true });

  const excludeRes = ensureGitLocalExclude(root);
  if (excludeRes.updated) actions.push(`git-info-exclude:+${excludeRes.added.join(',')}`);

  const primaryVerifySkill =
    info.existingVerifySkills.length > 0
      ? info.existingVerifySkills[0]
      : {
          name: `verify-${info.slug}`,
          skillMdRel: `.agents/skills/verify-${info.slug}/SKILL.md`,
          featureMapRel: `.agents/skills/verify-${info.slug}/features/README.md`,
        };

  if (info.existingVerifySkills.length === 0) {
    const skillDir = join(root, '.agents', 'skills', primaryVerifySkill.name);
    const featDir = join(skillDir, 'features');
    mkdirSync(featDir, { recursive: true });

    const testLines = info.commands.test.length
      ? info.commands.test.map((c) => `- \`${c}\``).join('\n')
      : '- 按本项目技术栈执行对应自动化测试命令';
    const verifyLines = info.commands.verify.length
      ? info.commands.verify.map((c) => `- \`${c}\``).join('\n')
      : '- 驱动真实用户入口并读回可观察结果';
    const fullAcceptLines = info.commands.fullAccept.length
      ? info.commands.fullAccept.map((c) => `- \`${c}\``).join('\n')
      : '- ⚠ 尚未配置全功能验收机器人：任何软件项目都必须设计并维护全功能验收机器人（如 `npm run verify:accept` / `scripts/e2e-robot.mjs`），在发布测试版后由 AI 自动全量跑通、自查自修至 100% 全绿后方可发正式版';
    const buildLines = info.commands.build.length
      ? info.commands.build.map((c) => `- \`${c}\``).join('\n')
      : '- 本项目为脚本/轻量工程，无需单独二进制构建';
    const boundaryLines = info.sensitiveBoundaries.length
      ? info.sensitiveBoundaries.map((b) => `- ${b}`).join('\n')
      : '- 严禁修改正式用户数据、泄露密钥/凭证或未经授权覆盖正式发布产物';

    const skillMd = `---
name: ${primaryVerifySkill.name}
description: ${info.projectName} 项目专属真实验证入口、门禁与功能地图技能。凡在本项目修改代码、规则、配置或打包流程后，交付前必须激活本技能执行真实运行取证。
---

# ${info.projectName} · 项目专属验证技能 (\`${primaryVerifySkill.name}\`)

## 1. Doctor（开工前只读诊断）
- 核对项目路径、Git 状态（\`git status --short\`，尊重未提交改动与并发窗口）及运行依赖是否齐备。
- 读取本项目既有文档：${info.existingRuleFiles.length ? info.existingRuleFiles.map((f) => `\`${f}\``).join('、') : '`AGENTS.md`'}、\`.agents/studio-project.json\` 与 \`.audit/lessons-regression-index.json\`。

## 2. Drive（真实编译、测试与验收命令）
### 自动化测试
${testLines}

### 静态/门禁核查
${verifyLines}

### 全功能验收机器人（测试版产出后、发正式版前必跑）
${fullAcceptLines}

### 构建/打包入口
${buildLines}

## 3. Evidence & Regression（证据与防复发闭环）
- 使用本机已安装的全局毕业引擎执行全闭环：
  \`node "${FORMAL_ENGINE_PATH}" intake|audit-verify-skill|freeze-and-verify|audit-qa-report|sync-regressions|backfill-lesson|verify-delivery\`
- 所有首败红灯、冻结校验、验证通过与历史错误回归统一沉淀在项目独立目录 \`.audit/\`，严禁与其他项目混用。

## 4. 数据安全与敏感边界
${boundaryLines}

## 5. 功能地图索引
- 详见 [\`features/README.md\`](./features/README.md)。
`;
    writeFileSync(join(skillDir, 'SKILL.md'), skillMd, 'utf8');

    const featureMapMd = `# ${info.projectName} · 架构与用户视角功能地图

- **真实项目目录**：\`${root}\`
- **主要技术栈**：${info.techStack.join(' / ') || '通用项目'}
- **适用平台**：${info.platforms.join(' / ')}
- **核心入口**：${info.entrypoints.map((e) => `\`${e}\``).join('、') || '见目录地图'}
- **模块地图**：${info.moduleMap.map((m) => `\`${m}\``).join('、') || '见项目根目录'}
- **项目专属规则**：${info.existingRuleFiles.map((f) => `\`${f}\``).join('、') || '`AGENTS.md`'}

## 验收与防污染红线
${boundaryLines}
`;
    writeFileSync(join(featDir, 'README.md'), featureMapMd, 'utf8');
    actions.push(`created:${primaryVerifySkill.skillMdRel}`);
  } else {
    actions.push(`reused:${primaryVerifySkill.skillMdRel}`);
  }

  const governanceRulePath = join(root, '.agents', 'rules', 'studio-governance.md');
  const ruleText = `# ${info.projectName} · 大师研发体系项目承接规则

1. **继承全局宪章 + 独立业务边界**：本项目自动继承全局 \`mengren-master-studio\`（v1.5.0）全自动研发治理引擎，但所有业务规则、历史错误与回归测试严格隔离在本项目内，严禁与其他项目串味。
2. **跨模型/新窗口接手必读顺序**：开工前依次读取 ${info.existingRuleFiles.length ? info.existingRuleFiles.map((f) => `\`${f}\``).join(' → ') + ' → ' : '`AGENTS.md` → '}\`.agents/studio-project.json\` → \`${primaryVerifySkill.skillMdRel}\` → \`.audit/lessons-regression-index.json\` → \`.audit/checkpoints/latest.json\`（若有未完结任务优先经 \`studio-engine.mjs resume\` 校验代次锁并先核验外部结果后续跑；已完结不误续；损坏须显式核对，不继承旧窗口权限、令牌或敏感内容，绝不让老板重复讲背景）。
3. **强制闭环、全功能验收机器人与反假绿硬锁**：非纯问答任务必须通过全局引擎 \`studio-engine.mjs\` 完成「验收合同 \`intake\` → 验证技能静态审计 \`audit-verify-skill\` → 首败留证 → 最小根因修复 → 回归固化 → 冻结复验 \`freeze-and-verify\` → 反假绿报告审计 \`audit-qa-report\` → 反事实经验沉淀 \`backfill-lesson\` → 交付终审 \`verify-delivery\`」；任何软件项目都必须设计并维护「全功能验收机器人」，发布测试版后必须由 AI 跑通全功能验收机器人至 100% 全绿并经总管亲自核验最差 Top 3 极值与逐过程轨迹（查出问题自动修彻底重跑，放水事故双单连坐，严禁让老板在中间测试反馈），只有全部通过后才可发布正式版；连续 2 次同类失败立即触发两败拆前提。
4. **本项目专属数据与发布红线**：
${(info.sensitiveBoundaries.length ? info.sensitiveBoundaries : ['遵守本项目既有 AGENTS.md / CLAUDE.md 的数据、密钥与发布边界，未经授权严禁改动生产环境或覆盖正式版本']).map((b) => `   - ${b}`).join('\n')}
`;
  writeFileSync(governanceRulePath, ruleText, 'utf8');
  actions.push('written:.agents/rules/studio-governance.md');

  const lessonsPath = join(root, '.audit', 'lessons-regression-index.json');
  if (!existsSync(lessonsPath)) {
    writeFileSync(lessonsPath, '[]\n', 'utf8');
    actions.push('initialized:.audit/lessons-regression-index.json');
  } else {
    actions.push('preserved:.audit/lessons-regression-index.json');
  }

  const agentsMdPath = join(root, 'AGENTS.md');
  if (!existsSync(agentsMdPath) && !overrides.skipCreateAgentsMd) {
    const refDoc = info.existingRuleFiles.includes('CLAUDE.md')
      ? '请先完整阅读 `CLAUDE.md` 与 `README.md`，再读取 `.agents/studio-project.json` 与 `.agents/rules/studio-governance.md`。'
      : '请先阅读 `README.md`、`.agents/studio-project.json`、`.agents/rules/studio-governance.md` 与本项目验证技能。';
    const agentsMd = `# ${info.projectName} · 通用 AI 研发入口（Antigravity / Codex / Claude Code 兼容）

${refDoc}

## 核心命令与验证入口
- **构建**：${info.commands.build.map((c) => `\`${c}\``).join('；') || '见项目文档'}
- **测试**：${info.commands.test.map((c) => `\`${c}\``).join('；') || '见项目文档'}
- **门禁/核查**：${info.commands.verify.map((c) => `\`${c}\``).join('；') || '见验证技能'}
- **验证技能**：\`${primaryVerifySkill.skillMdRel}\`
- **错误经验索引**：\`.audit/lessons-regression-index.json\`
- **跨窗断点位置**：\`.audit/checkpoints/latest.json\`

## 项目级边界
${(info.sensitiveBoundaries.length ? info.sensitiveBoundaries : ['不泄露密钥/隐私数据，不未经授权修改正式版本或覆盖用户数据']).map((b) => `- ${b}`).join('\n')}
`;
    writeFileSync(agentsMdPath, agentsMd, 'utf8');
    actions.push('created:AGENTS.md');
  }

  const profileDoc = {
    schema: 1,
    studioVersion: '1edc261ed073',
    initializedAt: new Date().toISOString(),
    projectName: info.projectName,
    slug: info.slug,
    rootDir: root,
    techStack: info.techStack,
    platforms: info.platforms,
    moduleMap: info.moduleMap,
    entrypoints: info.entrypoints,
    commands: info.commands,
    ruleEntries: {
      universalAgentsMd: existsSync(agentsMdPath) ? 'AGENTS.md' : null,
      claudeMd: existsSync(join(root, 'CLAUDE.md')) ? 'CLAUDE.md' : null,
      governanceRule: '.agents/rules/studio-governance.md',
    },
    verifySkill: primaryVerifySkill,
    auditLedgers: {
      auditDir: '.audit',
      lessonsIndex: '.audit/lessons-regression-index.json',
      latestCheckpoint: '.audit/checkpoints/latest.json',
      regressionManifest: existsSync(join(root, 'tests', 'regression-manifest.json'))
        ? 'tests/regression-manifest.json'
        : null,
    },
    sensitiveBoundaries: info.sensitiveBoundaries,
    releaseBoundaries: info.releaseBoundaries,
    multiWindowPolicy: {
      coordinatorLock: 'studio-engine.mjs acquire-lease / release-lease',
      checkpointResume: 'studio-engine.mjs checkpoint / resume',
      preserveConcurrentEdits: true,
    },
    toolCompatibility: {
      antigravity: 'active_via_global_plugin_and_dot_agents',
      codex: 'compatible_via_AGENTS_md_and_local_cli_commands',
      claudeCode: existsSync(join(root, 'CLAUDE.md'))
        ? 'compatible_via_CLAUDE_md_and_AGENTS_md'
        : 'compatible_via_AGENTS_md_and_local_cli_commands',
    },
  };
  writeFileSync(join(root, '.agents', 'studio-project.json'), JSON.stringify(profileDoc, null, 2) + '\n', 'utf8');
  actions.push('written:.agents/studio-project.json');

  return { ok: true, projectName: info.projectName, slug: info.slug, rootDir: root, actions, profile: profileDoc };
}

export function verifyProjectSetup(projectDir) {
  const root = resolve(projectDir);
  assertNotForbiddenPath(root);
  const profilePath = join(root, '.agents', 'studio-project.json');
  const govPath = join(root, '.agents', 'rules', 'studio-governance.md');
  const lessonsPath = join(root, '.audit', 'lessons-regression-index.json');
  const issues = [];
  if (!existsSync(profilePath)) issues.push('MISSING_STUDIO_PROJECT_JSON');
  if (!existsSync(govPath)) issues.push('MISSING_STUDIO_GOVERNANCE_RULE');
  if (!existsSync(lessonsPath)) issues.push('MISSING_LESSONS_INDEX');
  let profile = null;
  if (existsSync(profilePath)) {
    try {
      profile = JSON.parse(readFileSync(profilePath, 'utf8'));
      if (!profile.verifySkill?.skillMdRel || !existsSync(join(root, profile.verifySkill.skillMdRel))) {
        issues.push('MISSING_VERIFY_SKILL_MD');
      }
    } catch {
      issues.push('INVALID_STUDIO_PROJECT_JSON');
    }
  }
  if (existsSync(lessonsPath)) {
    try {
      const parsed = JSON.parse(readFileSync(lessonsPath, 'utf8'));
      if (!Array.isArray(parsed)) issues.push('INVALID_LESSONS_INDEX_FORMAT');
    } catch {
      issues.push('INVALID_LESSONS_INDEX_JSON');
    }
  }
  return { ok: issues.length === 0, rootDir: root, issues, profile };
}

function isMainEntry(metaUrl) {
  if (!process.argv[1]) return false;
  const norm = (p) => {
    let resolved = resolve(p);
    try {
      resolved = realpathSync(resolved);
    } catch {
      resolved = resolve(p);
    }
    return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
  };
  return norm(process.argv[1]) === norm(fileURLToPath(metaUrl));
}

if (isMainEntry(import.meta.url)) {
  const args = process.argv.slice(2);
  const mode = args[0];
  const target = args[1] || process.cwd();
  try {
    if (mode === '--check') {
      console.log(JSON.stringify(inspectProject(target), null, 2));
    } else if (mode === '--init') {
      console.log(JSON.stringify(bootstrapProject(target), null, 2));
    } else if (mode === '--verify') {
      const res = verifyProjectSetup(target);
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exit(1);
    } else {
      console.error('Usage: node studio-project-bootstrap.mjs <--check|--init|--verify> <projectDir>');
      process.exit(2);
    }
  } catch (err) {
    console.error(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
    process.exit(1);
  }
}
