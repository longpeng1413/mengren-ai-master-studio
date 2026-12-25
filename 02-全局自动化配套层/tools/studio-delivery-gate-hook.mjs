import { createHash, createHmac } from 'node:crypto';
import {
  appendFileSync,
  closeSync,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { homedir, hostname, tmpdir, userInfo } from 'node:os';
import { basename, dirname, extname, isAbsolute, join, relative, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const NORMALIZED_THIS_DIR = THIS_DIR.replace(/\\/g, '/').toLowerCase();
const IS_GEMINI_TOOLS_DIR = NORMALIZED_THIS_DIR.endsWith('/.gemini/config/tools');
const GEMINI_DIR = IS_GEMINI_TOOLS_DIR ? resolve(THIS_DIR, '..', '..') : join(homedir(), '.gemini');
const GEMINI_CONFIG_DIR = IS_GEMINI_TOOLS_DIR ? resolve(THIS_DIR, '..') : join(GEMINI_DIR, 'config');
const STATE_FALLBACK_DIR = join(GEMINI_DIR, 'antigravity', 'scratch', 'studio-gate-states');
const DIAG_LOG = join(GEMINI_DIR, 'antigravity', 'scratch', 'studio-delivery-gate.log');

const MAX_CONSECUTIVE_STOP_BLOCKS = 3;
const MAX_BG_SUSPEND_COUNT = 3;
const MAX_BG_SUSPEND_IDLE_MS = 15 * 60 * 1000;
const PENDING_SUBAGENT_TTL_MS = 30 * 60 * 1000;
const MAX_SUBAGENT_CONV_MAP = 60;
const TRANSCRIPT_SNIFF_BYTES = 65536;
const TRANSCRIPT_SNIFF_LINES = 16;

export const SUBAGENT_CAPABLE_HOSTS = new Set(['antigravity', 'claude']);

const CANONICAL_SUBAGENT_ROLES = new Set([
  'pstack-architect',
  'pstack-builder',
  'pstack-comment-sicko',
  'pstack-qa-monkey',
]);

const CODE_PROJECT_MARKERS = [
  '.git',
  'package.json',
  'Cargo.toml',
  'pyproject.toml',
  'requirements.txt',
  'pubspec.yaml',
  'go.mod',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'src-tauri',
  'manifest.json',
];

const WRITE_TOOL_NAMES = new Set([
  'edit_file',
  'write_file',
  'write_to_file',
  'replace_file_content',
  'multi_replace_file_content',
  'mcp_agy-fast_fast_apply_edits',
  'edit',
  'write',
  'multiedit',
  'notebookedit',
]);

const EXEC_TOOL_NAMES = new Set([
  'run_command',
  'bash',
  'shell',
  'mcp_agy-fast_fast_run_checks',
]);

const SUBAGENT_TOOL_NAMES = new Set(['invoke_subagent', 'agent', 'task']);
const READ_IMAGE_TOOL_NAMES = new Set(['read_file', 'view_file', 'read']);
const IMAGE_FILE_EXT_RE = /\.(?:png|jpe?g|webp)$/i;
const MAX_INSPECT_IMAGE_BYTES = 25 * 1024 * 1024;
const MAX_VISUAL_INSPECTIONS = 50;
const GUI_TECH_DESKTOP_RE = /(?:tauri|electron|flutter|webview|wpf|winforms|winui|maui|qt)/i;
const GUI_CARGO_DESKTOP_RE = /\b(?:tauri|eframe|egui|iced|slint|dioxus-desktop|gpui)\b/;
const GUI_CSPROJ_UI_RE = /<(?:UseWPF|UseWindowsForms|UseWinUI|UseMaui)>\s*true\s*<\/(?:UseWPF|UseWindowsForms|UseWinUI|UseMaui)>/i;
const GUI_CMAKE_UI_RE = /\b(?:Qt5|Qt6|SDL2|imgui)\b/;
const GUI_WEB_PKG_DEPS = new Set(['react-dom', 'vue', 'svelte', 'next', 'nuxt', '@angular/core', 'solid-js']);
const GUI_SCAN_SKIP_DIRS = new Set(['node_modules', 'target', 'dist', 'build', 'out', 'vendor', '__pycache__', 'venv', '.venv']);
const MANAGE_TASK_TOOL_NAMES = new Set(['manage_task']);
const SEND_MESSAGE_TOOL_NAMES = new Set(['send_message', 'sendmessage']);
const WORKFLOW_SWARM_TOOL_NAMES = new Set(['swarm', 'run_workflow']);
const COLLAB_DIVERGENCE_RE = /(?:分歧|驳回|否决|拒绝|风险|阻塞|红灯|失败|不通过|回滚|争议|撤回|打回|blocker|reject|disagree|conflict|failed|error)/i;
const STUDIO_ENGINE_CORE_SUBCMD_RE = /\b(intake|audit-verify-skill|freeze-and-verify|audit-qa-report|sync-regressions|backfill-lesson|verify-delivery|auto-cycle|verify-bundle)\b/i;

export const COLLAB_LOG_HEADER =
  '# 💬 AI 大师团队实时群聊直播（自动维护）\n\n' +
  '> 编辑器右侧分屏打开本文件，即可零打扰实时围观五岗大师派单原话、分歧交锋与门禁实测结论。\n\n' +
  '---\n';

export const ROLE_DISPLAY_MAP = {
  'pstack-mode': '👔 研发总管 (pstack-mode)',
  'pstack-architect': '🏗️ 首席架构师 (pstack-architect)',
  'pstack-builder': '🛠️ 主力研发大师 (pstack-builder)',
  'pstack-qa-monkey': '🐒 真机混乱猴子 (pstack-qa-monkey)',
  'pstack-comment-sicko': '🌿 代码除草园丁 (pstack-comment-sicko)',
  'studio-engine.mjs': '⚙️ 确定性治理引擎 (studio-engine.mjs)',
  'studio-engine': '⚙️ 确定性治理引擎 (studio-engine.mjs)',
  'studio-delivery-gate': '🛡️ 交付终审门禁 (studio-delivery-gate)',
  swarm: '🐝 并发编排集群 (swarm)',
  run_workflow: '🐝 并发编排集群 (swarm)',
  all: '📢 全员群',
  subagent: '🤖 协作子智能体',
  peer: '🤖 协作子智能体',
};

const ENGINE_SUBCMD_LABELS = {
  intake: '建单立合同',
  'audit-verify-skill': '审计验证技能',
  'freeze-and-verify': '冻结代码并真实验证',
  'audit-qa-report': '机械反假绿审计',
  'sync-regressions': '固化回归门禁',
  'backfill-lesson': '反事实经验回填',
  'verify-delivery': '整单交付终审',
  'auto-cycle': '全自动闭环巡检',
  'verify-bundle': '交付打包校验',
};

export const DECISIONS_TSV_HEADER = 'timestamp\tagent\ttask\tdecision\tverification_cmd\tresult\n';

const NON_CODE_DOC_EXTS = new Set(['.md', '.txt', '.rst', '.adoc', '.log']);

const CODE_EXT_RE = /\.(?:[cm]?[jt]sx?|rs|py|go|java|kt|kts|dart|swift|c|cc|cpp|h|hpp|cs|vue|svelte|html?|css|scss|less|sql|sh|ps1|bat|cmd|toml|yaml|yml|json|gradle|xml)$/i;

const CORE_GOVERNANCE_PATH_RE = /(?:studio-engine\.mjs|studio-delivery-gate-hook\.mjs|studio-session-start-hook\.mjs|studio-pre-tool-guard\.mjs|studio-universal-guard\.mjs|hooks\.fragment\.json|hooks\.json|(?:^|[\\/])schema[./_-])/i;

const SHARED_FRONTEND_PATH_RE = /^(?:app\/src|src|frontend|client|ui|components|pages|views|web\/src)\//i;

const HARD_FORMAL_RELEASE_RE = /(?:(?:^|[\s"'\\/])(?:release(?:[_-][a-z0-9._-]+)?\.(?:sh|ps1|py|mjs|js|cjs|ts|bat|cmd)|deploy(?:[_-][a-z0-9._-]+)?\.(?:sh|ps1|py|mjs|js|cjs|ts|bat|cmd)|(?:server|backend|api|desktop|android|web|windows|mobile|client|all)[_-](?:deploy|release)(?:[_-][a-z0-9._-]+)?\.(?:sh|ps1|py|mjs|js|cjs|ts|bat|cmd)|(?:package|pack|bundle)[_-][a-z0-9._-]+\.(?:sh|ps1|py|mjs|js|cjs|ts|bat|cmd)|installer[\\/]build(?:[_-][a-z0-9._-]+)?\.(?:ps1|sh|py|bat|cmd|mjs|js))(?=$|[\s"'&|;])|\b(?:publish-release|npm\s+publish|gh\s+release\s+create|build-release(?:[-_.a-z0-9]*)?|(?:npm|pnpm|yarn)\s+(?:run\s+)?build:release|iscc(?:\.exe)?\b|makensis(?:\.exe)?\b|msiexec(?:\.exe)?\b[^\r\n]*\s\/[ipx]\b|tauri\s+build(?![^\r\n]*(?:--no-bundle|--debug))\b|gradle(?:w)?\b[^\r\n]*\b(?:assembleRelease|bundleRelease)\b|flutter\s+build\s+(?:apk|appbundle|windows|macos|linux)\b[^\r\n]*--release\b))/i;

const MULTI_PLATFORM_RELEASE_RE = /(?:^|[^a-z0-9])(?:all|multi|full|monorepo|workspace)(?=$|[^a-z0-9])/i;

const SERVER_PLATFORM_TOKEN_RE = /(?:^|[^a-z0-9])(?:server|backend|systemd|deploy[_-]api|api[_-]deploy|api[_-]server|api[_-]test|api[_-]service)(?=$|[^a-z0-9])/i;

const SHELL_PASSIVE_CONTEXT_FIRST_WORDS = new Set(['cd', 'pushd', 'popd', 'set-location', 'sl', 'chdir', 'export', 'unset']);

const GRAY_BUILD_SCRIPT_RE = /(?:^|[\s"'\\/])(?:android-build|windows-build|desktop-build|build-all|build)\.(?:sh|ps1|py|bat|cmd|mjs|js|cjs)(?=$|[\s"'&|;])/i;
const CANDIDATE_FLAG_RE = /(?:--test\b|--debug\b|--candidate\b|--no-release\b|--no-bundle\b|\bSTUDIO_TEST_BUILD=1\b)/i;
const RELEASE_FLAG_RE = /(?:--release\b|--prod\b|--publish\b)/i;

const CANDIDATE_BUILD_RE = /\b(?:tauri\s+build\b[^\r\n]*(?:--no-bundle|--debug)|cargo\s+(?:build|b|rustc)\b|(?:npm|pnpm|yarn)\s+(?:run\s+)?build(?::(?!release\b)\S+)?\b|vite\s+build|tsc\b|gradle(?:w)?\b[^\r\n]*(?:assembleDebug|assemble|bundle|build)\b|flutter\s+build\b|go\s+build\b|pyinstaller\b|electron-builder\b)/i;

const NON_BUILD_FIRST_WORDS = new Set([
  'echo',
  'printf',
  'write-output',
  'rg',
  'grep',
  'select-string',
  'cat',
  'get-content',
  'head',
  'tail',
  'ls',
  'dir',
  'pwd',
  'get-process',
  'gps',
  'get-ciminstance',
  'gcim',
  'get-wmiobject',
  'gwmi',
  'ps',
  'pgrep',
  'pidof',
  'tasklist',
  'get-item',
  'gi',
  'get-childitem',
  'gci',
  'get-itemproperty',
  'gp',
  'test-path',
  'resolve-path',
  'get-filehash',
  'stat',
  'file',
  'wc',
  'which',
  'type',
  'select-object',
  'select',
  'format-table',
  'ft',
  'format-list',
  'fl',
  'where-object',
  'where',
  'measure-object',
  'measure',
  'sort-object',
  'sort',
]);

const PS_SCRIPTBLOCK_CAPABLE_WORDS = new Set([
  'select-object',
  'select',
  'format-table',
  'ft',
  'format-list',
  'fl',
  'where-object',
  'where',
  'measure-object',
  'measure',
  'sort-object',
  'sort',
]);

const NON_BUILD_GIT_SUBCMDS = new Set([
  'commit',
  'tag',
  'log',
  'status',
  'diff',
  'show',
  'add',
  'branch',
  'notes',
  'grep',
  'rev-parse',
  'ls-files',
]);

const DESKTOP_COPY_TARGET_RE = /(?:Desktop|桌面|USERPROFILE[\\/]+Desktop|GetFolderPath\s*\(\s*['"]Desktop['"]\s*\)|SpecialFolder(?:\.|::)Desktop|~[\\/]Desktop|%USERPROFILE%[\\/]Desktop|release-out|dist-release)/i;
const BINARY_ARTIFACT_RE = /\.(?:exe|dll|so|dylib|apk|aab|msi|msix|dmg|pkg|appimage|deb|rpm|zip|7z|tar\.gz|tgz|ime)\b/i;
const DOC_ONLY_COPY_RE = /\.(?:md|html?|pdf|png|jpe?g|webp|svg|txt|csv|tsv|json|log)\b/i;
const BUILD_DIR_HINT_RE = /(?:^|[\s"'\\/])(?:target[\\/]release|src-tauri|dist(?:-web|-obf)?|release-out|(?:out|bundle)(?=[\\/]))(?:[\\/]|$|[\s"'&|;])/i;
const SHELL_COPY_FIRST_WORDS = new Set([
  'copy-item',
  'move-item',
  'cp',
  'mv',
  'cpi',
  'mi',
  'robocopy',
  'xcopy',
  'expand-archive',
  'compress-archive',
  'copy',
  'move',
]);
const SUBSHELL_COPY_VERB_RE = /(?:^|[\s;|&(])(?:Copy-Item|Move-Item|Compress-Archive|Expand-Archive|robocopy|xcopy|cpi|mi|cp|mv)\s+/i;
const SCRIPT_COPY_CALL_RE = /(?:\b(?:copyFileSync|cpSync|renameSync|shutil\.copy(?:2|file|tree)?|shutil\.move)\b|\bfs\.promises\.(?:copyFile|rename)\b|\[(?:System\.)?IO\.File\]::(?:Copy|Move)\b)/i;

export const BUILT_IN_PRIVATE_DIR_NAMES = new Set(['private', 'private-signing', 'secrets', '.ssh', '.gnupg']);
const FORBIDDEN_PRIVATE_PATH_RE = /(?:^|[\\/])(?:private|private-signing|secrets|\.ssh|\.gnupg)(?:$|[\\/])/i;
export const ROBOT_SCAN_SAFE_DIRS = ['scripts', 'tools', 'tests', 'e2e', 'qa', 'automation'];
export const ROBOT_EXCLUDED_FILE_RE = /(?:\.(?:test|spec)\.[a-z0-9]+$|^verify-install\.|^probe-|^mock-|^fixture)/i;
const SYSTEM_INSTALL_PATH_RE = /(?:Program Files(?: \(x86\))?|ProgramData|AppData(?:[\\/](?:Local|Roaming))?|%LOCALAPPDATA%|%APPDATA%|\$env:(?:LOCALAPPDATA|APPDATA|ProgramFiles)|\/Applications\/|\/opt\/|\/usr\/local\/bin|\/usr\/bin)/i;
const TEMP_DIR_PATH_RE = /(?:^|[\\/])(?:tmp|temp|appdata[\\/]local[\\/]temp|\.gemini)(?:$|[\\/])|%TEMP%|%TMP%|\$env:(?:TEMP|TMP)\b/i;
const INSTALLER_EXEC_NAME_RE = /(?:^|[\\/])(?:[^\\/]*-setup\.exe|[^\\/]*installer[^\\/]*\.exe|setup[^\\/]*\.exe|[^\\/]+\.msix?)$/i;
const INTERPRETER_FIRST_WORDS = new Set(['bash', 'sh', 'zsh', 'pwsh', 'powershell', 'node', 'python', 'python3', 'py', 'cmd']);
const MAX_FUTURE_CLOCK_SKEW_MS = 60_000;

const GENERIC_TEST_CMD_RE = /\b(?:npm\s+(?:run\s+)?test(?::\S+)?|node\s+[^\r\n]*--test\b|cargo\s+test|pytest\b|python(?:3)?\s+-m\s+unittest|go\s+test|flutter\s+test|vitest\b|jest\b|playwright\b|cypress\b|verify(?::|[-_])\S+|ui-probe\b|e2e\b)\b/i;

const RUNTIME_VERIFY_CMD_RE = /\b(?:verify-[a-z0-9_-]+\.(?:mjs|js|ts|sh|ps1|py)|robot-[a-z0-9_-]+\.(?:ps1|py|sh|mjs|js|ts)|full-accept(?:-[a-z0-9_-]+)?\.(?:ps1|py|sh|mjs|js|ts)|ui-probe|e2e(?:-robot)?(?:-[a-z0-9_-]+)?\.(?:mjs|js|ts|py|sh|ps1)|playwright\s+test|cypress\s+run|npm\s+run\s+(?:verify:(?:ui|e2e|android|desktop|smoke|real|accept|full|all)(?::\S+)?|robot:\S+)|adb\s+shell\s+(?:am\s+instrument|monkey|dumpsys\s+gfxinfo)|gradle(?:w)?\b[^\r\n]*\bconnected[a-z0-9_]*androidtest\b|flutter\s+drive\b|flutter\s+test\b[^\r\n]*integration_test|pytest\b[^\r\n]*(?:e2e|robot|accept|ui[_-]probe|real))\b/i;
const FULL_ACCEPT_SCRIPT_NAME_RE = /^(?:verify:(?:accept|full|all|e2e|robot)(?::(?:desktop|android|mobile|web|server))?|robot:(?:desktop|android|mobile|web|server|all|full)|test:(?:e2e|accept|full|all)(?::(?:desktop|android|mobile|web|server))?|accept(?::(?:desktop|android|mobile|web|server))?|e2e(?::full|:all|:robot|:desktop|:android|:web|:server)?)$/i;
const FULL_ACCEPT_CMD_MARKER_RE = /\b(?:verify:(?:accept|full|all|e2e|robot)(?::\S+)?|robot:(?:desktop|android|mobile|web|server|all|full)|test:(?:e2e|accept|full|all)(?::\S+)?|e2e-robot(?:-[a-z0-9_-]+)?(?:\.[a-z0-9]+)?|full-e2e(?:-[a-z0-9_-]+)?(?:\.[a-z0-9]+)?|accept-robot(?:-[a-z0-9_-]+)?(?:\.[a-z0-9]+)?|robot-[a-z0-9_-]+(?:\.(?:ps1|py|sh|mjs|js|ts))?|full-accept(?:-[a-z0-9_-]+)?(?:\.(?:ps1|py|sh|mjs|js|ts))?|verify-(?:accept|full|all|robot|desktop|android|windows|web|server|e2e)[a-z0-9_-]*\.(?:ps1|py|sh|mjs|js|ts)|verify-[a-z0-9_-]+\.(?:mjs|js|ts|sh|ps1|py)\s+(?:accept|full|all|robot))\b/i;
export const SCRIPTS_ROBOT_FILE_RE = /^(?:(?:e2e-robot|full-e2e|accept-robot|full-accept|acceptance-robot|qa-robot)(?:-(?:desktop|android|mobile|web|server|windows|all|full))?|verify-(?:accept|full|all|robot|desktop|android|windows|web|server|e2e)[a-z0-9_-]*|robot-[a-z0-9_-]+|[a-z0-9_-]+-robot)\.(?:mjs|js|ts|py|sh|ps1)$/i;
const ANDROID_NO_DEVICE_OUT_RE = /(?:no devices\/emulators found|error:\s*no devices|0 devices connected|device offline|no connected devices)/i;
const PLACEHOLDER_DEVICE_ID_RE = /^(?:mock|fake|dummy|none|null|unknown|n\/a|na|placeholder|todo|tbd|0+|test[-_]?device|stub|simulator[-_]?stub)$/i;
const INTERNAL_AUDIT_LEDGER_FILE_RE = /^(?:runtime-verify-|verify-pass-|verify-latest-|delivery-qualified-|contract-|gate-circuit-breaker\.json|lessons-regression-index\.json|latest\.json$)/i;
const UNIT_TEST_REPORT_KIND_RE = /^(?:unit|unit[-_]?test|cargo[-_ ]?test|vitest|jest|mocha|unittest|pytest[-_]?unit|static[-_]?check|lint)$/i;
const EXPLICIT_OUT_FLAG_RE = /^(?:--out|--report|--output|--json-out|-o)$/;
const EXPLICIT_OUT_EQ_RE = /^(?:--out|--report|--output|--json-out|-o)=(.+)$/;
const AD_HOC_LOCAL_PROBE_RE = /(?:^|[\\/\s"'])(?:\.audit[\\/])?probe-[a-z0-9_-]+(?:\.(?:mjs|js|ts|py|ps1|json))?\b/i;
const WEAK_HEAD_FIRST_WORDS = new Set([
  'true',
  ':',
  'echo',
  'printf',
  'write-output',
  'select-string',
  'get-content',
  'cat',
  'rg',
  'grep',
  'pwd',
  'ls',
  'dir',
  'head',
  'tail',
  'whoami',
  'hostname',
  'date',
]);
const WEAK_NON_VERIFY_RE = /\b(?:doctor|--help|-h|--version|adb\s+devices|adb\s+forward\s+--list)\b/i;

const PROTECTED_GATE_FILE_RE = /(?:^|[\\/])(?:\.audit[\\/](?:verify-pass-|verify-latest-|delivery-qualified-|runtime-verify-)[^\\/]+\.json|\.audit[\\/]evidence[\\/][^\\/]+\.json|\.audit[\\/]gate-circuit-breaker\.json|studio-gate-states[\\/][^\\/]+\.json|studio-gate-state-[^\\/]+\.json)$/i;
const GLOBAL_HOOK_CONFIG_RE = /(?:^|[\\/])(?:\.gemini[\\/]config[\\/](?:hooks\.json|tools[\\/]studio-[^\\/]+\.mjs)|\.claude[\\/](?:settings\.json|tools[\\/]studio-[^\\/]+\.mjs)|\.cursor[\\/](?:hooks\.json|tools[\\/]studio-[^\\/]+\.mjs))$/i;
export const SHELL_EXPLICIT_WRITE_RE =
  /(?:Set-Content|Add-Content|Out-File|Remove-Item|Clear-Content|Rename-Item|Move-Item|Copy-Item|(?:^|[\s;|&(])(?:ri|sc|ac|clc|cpi|mi|rni)\s+(?!=)|\brm\b|\bdel\b|\berase\b|\bmv\b|\bcp\b|\btee\b|writeFileSync|appendFileSync|unlinkSync|rmSync|\bfs(?:\.promises)?\.(?:writeFile|appendFile|unlink|rm|rename|copyFile|createWriteStream)\b|\b(?:writeFile|appendFile|unlink|rm|rename|copyFile|createWriteStream)\s*\(|truncate|sed\s+-i|open\s*\([^)\r\n]*['"][wax+][bt+]*['"]|\.write_(?:text|bytes)\s*\(|os\.(?:remove|unlink)\s*\(|shutil\.rmtree\s*\(|\[(?:System\.)?IO\.File\]::(?:WriteAllText|WriteAllBytes|AppendAllText|Delete)\b)/i;
const SHELL_REDIRECT_RE = /(?<![=\-!<>])(?:>{1,2}|>\|)(?!=|\s*&)\s*["']?[^\s&|;]+/;
const UNQUOTED_SHELL_META_RE = /[|&;`]|\$\(/;
const RUNTIME_OUTPUT_FATAL_RE = /(?:ERR_CONNECTION_REFUSED|localhost:\d{4,5}\s*(?:refused|failed)|BLACK_SCREEN|WHITE_SCREEN|UnhandledPromiseRejection|FATAL|\[FATAL\]|AssertionError|exitCode["']?\s*[:=]\s*[1-9])/i;

const GENERIC_DANGER_RULES = [
  {
    kind: 'git',
    re: /\bgit(?:\s+(?:-[A-Za-z]\s+(?:"[^"]*"|'[^']*'|\S+)|--[A-Za-z0-9-]+(?:=\S+)?))*\s+(?:push\b[^\r\n]*--force\b|reset\s+--hard\b)/i,
    reason: '大师工坊物理护栏：禁止未经老板明确授权执行破坏性 git push --force 或 git reset --hard',
  },
  {
    kind: 'rm',
    re: /\brm\s+-rf\s+(?:\/(?:\s|$)|"\$[A-Za-z_]\w*"(?:\s|\/\*|$))/i,
    reason: '大师工坊物理护栏：禁止根目录或无前缀锁定的裸变量递归 rm -rf，请使用受限清理器',
  },
];

const KILL_CMD_RE = /\b(?:taskkill|Stop-Process|kill\s+-9|kill\s+-SIGKILL|pkill|killall)\b/i;
const TEST_RUNNER_KILL_TARGET_RE = /\b(?:playwright|vitest|jest|pytest|verify-[a-z0-9_-]*|e2e-robot|accept-robot|cargo\s+test|flutter\s+test)\b/i;

const PREMATURE_DELIVERY_CLAIM_RE = /(?:正式交付|交付验收|交付给你|已完成全部|全部完成|已放到桌面|测试版已就绪|桌面测试版已|全部通过[^。！？\n]{0,20}直接体验|可以直接体验|验收全部通过|可以放心使用)/i;
const WAIT_BG_DECLARE_RE = /(?:后台[^。！？\n]{0,16}(?:运行|执行|编译|测试|验证|跑)|等待[^。！？\n]{0,16}(?:完成|结束|回调|结果)|完成后[^。！？\n]{0,16}(?:通知|继续|核验|汇报)|挂起等待|仍在运行)/i;

const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const SINGLE_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TRANSCRIPT_MSG_RE = /\[Message\]\s+timestamp=([^\s]+)\s+sender=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=\s|\\n|$)/i;

function safeJsonParse(raw, fallback = null) {
  try {
    const text = typeof raw === 'string' ? raw.replace(/^\uFEFF/, '') : '';
    return text && text.trim() ? JSON.parse(text) : fallback;
  } catch {
    return fallback;
  }
}

function sha256Text(text) {
  return createHash('sha256').update(String(text || ''), 'utf8').digest('hex');
}

export function sha256File(filePath) {
  try {
    const st = statSync(filePath);
    if (!st.isFile()) return null;
    return createHash('sha256').update(readFileSync(filePath)).digest('hex');
  } catch {
    return null;
  }
}

function getMachineSealKey() {
  if (process.env.STUDIO_GATE_SEAL_KEY) return String(process.env.STUDIO_GATE_SEAL_KEY);
  let user = 'user';
  try { user = userInfo().username || 'user'; } catch {}
  return sha256Text(`mengren-studio-gate-seal-v2|${hostname()}|${user}|${GEMINI_CONFIG_DIR}`);
}

function canonicalizeJsonValue(val) {
  if (val === null || typeof val !== 'object') return val;
  if (Array.isArray(val)) return val.map(canonicalizeJsonValue);
  const out = {};
  for (const key of Object.keys(val).sort()) {
    if (val[key] !== undefined) out[key] = canonicalizeJsonValue(val[key]);
  }
  return out;
}

export function signReceiptPayload(payloadObj) {
  const clone = { ...payloadObj };
  delete clone.integritySig;
  const canonical = JSON.stringify(canonicalizeJsonValue(clone));
  return createHmac('sha256', getMachineSealKey()).update(canonical, 'utf8').digest('hex');
}

export function verifyReceiptSignature(doc) {
  if (!doc || typeof doc !== 'object' || typeof doc.integritySig !== 'string' || !doc.integritySig) {
    return false;
  }
  return signReceiptPayload(doc) === doc.integritySig;
}

export function stripQuotedText(cmd) {
  let text = String(cmd || '');
  text = text.replace(/<<-?\s*['"]?([A-Za-z_]\w*)['"]?[\r\n]+[\s\S]*?(?:^|[\r\n])\1(?=$|[\r\n])/g, ' <<EOF ');
  let out = '';
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (quote === '"' && (ch === '\\' || ch === '`') && i + 1 < text.length) {
        i++;
        continue;
      }
      if (ch === quote) {
        quote = null;
        out += '""';
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    out += ch;
  }
  if (quote) out += '""';
  return out;
}

function stripInlineShellComment(seg) {
  const text = String(seg || '');
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (quote === '"' && (ch === '\\' || ch === '`') && i + 1 < text.length) {
        i++;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '#' && (i === 0 || /\s/.test(text[i - 1]))) {
      return text.slice(0, i).trim();
    }
  }
  return text.trim();
}

function splitShellSegments(cmd) {
  const text = String(cmd || '');
  const segments = [];
  let cur = '';
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      cur += ch;
      if (quote === '"' && (ch === '\\' || ch === '`') && i + 1 < text.length) {
        cur += text[++i];
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    const two = text.slice(i, i + 2);
    if (two === '&&' || two === '||' || two === '|&') {
      if (cur.trim()) segments.push(cur.trim());
      cur = '';
      i++;
      continue;
    }
    if ((ch === '|' && text[i - 1] !== '>' && text[i + 1] !== '|') || ch === ';' || ch === '\n' || ch === '\r') {
      if (cur.trim()) segments.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) segments.push(cur.trim());
  return segments;
}

function extractSegmentHead(seg) {
  let rest = String(seg || '').trim();
  const envPrefixTokens = [];
  while (/^[A-Za-z_]\w*=(?:"(?:\\.|[^"])*"|'[^']*'|\S+)\s+/.test(rest) || /^[&.]\s+/.test(rest)) {
    const envM = rest.match(/^([A-Za-z_]\w*=(?:"(?:\\.|[^"])*"|'[^']*'|\S+))\s+/);
    if (envM) {
      envPrefixTokens.push(envM[1]);
      rest = rest.slice(envM[0].length);
      continue;
    }
    const psCallM = rest.match(/^[&.]\s+/);
    if (psCallM) {
      rest = rest.slice(psCallM[0].length);
    }
  }
  const envPart = envPrefixTokens.join(' ');
  const headMatch = rest.match(/^(?:"([^"]+)"|'([^']+)'|(\S+))(?:\s+(.*))?$/s);
  if (!headMatch) return { envPart, rawHead: '', firstWord: '', argsRest: '', rest };
  const rawHead = headMatch[1] ?? headMatch[2] ?? headMatch[3] ?? '';
  const firstWord = basename(rawHead).toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, '');
  return { envPart, rawHead, firstWord, argsRest: headMatch[4] || '', rest };
}

const POSIX_SUBSHELL_PREFIX_RE =
  /^(?:(?:env|sudo|command|exec)\s+)*(?:["']?[^\s"']*[\\/])?(?:bash|sh|zsh)(?:\.exe)?["']?\s+(?:(?:--[A-Za-z0-9-]+|-(?!-[A-Za-z0-9])[A-Za-z0-9]+(?:\s+(?!-[A-Za-z]*c\b)[A-Za-z0-9_.][A-Za-z0-9_.-]*)?)\s+)*-[A-Za-z]*c\s+/i;
const WIN_SUBSHELL_PREFIX_RE =
  /^(?:(?:env|sudo|command|exec)\s+)*(?:["']?[^\s"']*[\\/])?(?:(?:pwsh|powershell|cmd)(?:\.exe)?["']?\s+(?:(?:-[A-Za-z0-9]+(?:\s+(?!-Command\b|-c\b|\/c\b)[A-Za-z0-9_.][A-Za-z0-9_.-]*)?|\/[A-Za-z]+(?::\S+)?)\s+)*(?:-Command|-c|\/c)|(?:iex|invoke-expression))\s+/i;

function extractQuotedArgument(text, startIdx) {
  let idx = startIdx;
  while (idx < text.length && /\s/.test(text[idx])) idx++;
  const quote = text[idx];
  if (quote !== '"' && quote !== "'") return null;
  let inner = '';
  for (let i = idx + 1; i < text.length; i++) {
    const ch = text[i];
    if (quote === '"') {
      if (ch === '\\' && i + 1 < text.length) {
        const next = text[i + 1];
        if (next === '"' || next === '\\' || next === '$') {
          inner += next;
          i++;
          continue;
        }
      }
      if (ch === '`' && i + 1 < text.length && text[i + 1] === '"') {
        inner += '"';
        i++;
        continue;
      }
    }
    if (ch === quote) {
      return { inner, endIdx: i + 1 };
    }
    inner += ch;
  }
  return null;
}

function hasShellCommandSubstitution(seg) {
  const text = String(seg || '');
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      if (ch === '\\' && i + 1 < text.length) {
        i++;
        continue;
      }
      if (ch === '`' && i + 1 < text.length) {
        const next = text[i + 1];
        if (next === '"' || next === '$' || next === '`' || /[nrt0abfvux]/i.test(next)) {
          i++;
          continue;
        }
        return true;
      }
      if (ch === '$' && text[i + 1] === '(') return true;
      if (ch === '"') quote = null;
      continue;
    }
    if (ch === '\\' && i + 1 < text.length && (text[i + 1] === '$' || text[i + 1] === '`')) {
      i++;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === '$' && text[i + 1] === '(') return true;
    if (ch === '`') return true;
  }
  return false;
}

function hasPowerShellScriptBlock(seg) {
  const text = String(seg || '');
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (quote === '"' && (ch === '\\' || ch === '`') && i + 1 < text.length) {
        i++;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '{') return true;
  }
  return false;
}

function isSafeReadOnlySegment(head, seg) {
  if (!head?.firstWord || !NON_BUILD_FIRST_WORDS.has(head.firstWord)) return false;
  if (hasShellCommandSubstitution(seg)) return false;
  if (PS_SCRIPTBLOCK_CAPABLE_WORDS.has(head.firstWord) && hasPowerShellScriptBlock(seg)) return false;
  return true;
}

function extractCommandSubstitutions(seg) {
  const text = String(seg || '');
  const out = [];
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      if (ch === '\\' && i + 1 < text.length) {
        i++;
        continue;
      }
      if (ch === '`' && i + 1 < text.length) {
        const next = text[i + 1];
        if (next === '"' || next === '$' || next === '`' || /[nrt0abfvux]/i.test(next)) {
          i++;
          continue;
        }
      }
      if (ch === '"') {
        quote = null;
        continue;
      }
    } else {
      if (ch === '\\' && i + 1 < text.length && text[i + 1] === '$') {
        i++;
        continue;
      }
      if (ch === "'" || ch === '"') {
        quote = ch;
        continue;
      }
    }
    if (ch === '$' && text[i + 1] === '(') {
      let depth = 1;
      let innerQuote = null;
      let j = i + 2;
      for (; j < text.length && depth > 0; j++) {
        const c = text[j];
        if (innerQuote === "'") {
          if (c === "'") innerQuote = null;
          continue;
        }
        if (innerQuote === '"') {
          if ((c === '\\' || c === '`') && j + 1 < text.length) {
            j++;
            continue;
          }
          if (c === '"') innerQuote = null;
          continue;
        }
        if (c === "'" || c === '"') {
          innerQuote = c;
          continue;
        }
        if (c === '(') depth++;
        else if (c === ')') depth--;
      }
      if (depth === 0) {
        const inner = text.slice(i + 2, j - 1).trim();
        if (inner) out.push(inner);
        i = j - 1;
      }
    }
  }
  return out;
}

export function unwrapSubshellCommands(cmd, depth = 0, opts = {}) {
  const leafOnly = opts?.leafOnly === true;
  const out = [];
  for (const rawSeg of splitShellSegments(cmd)) {
    const seg = stripInlineShellComment(rawSeg);
    if (!seg) continue;
    if (depth >= 3) {
      out.push(seg);
      continue;
    }
    const { envPart, rest } = extractSegmentHead(seg);
    const posixMatch = rest.match(POSIX_SUBSHELL_PREFIX_RE);
    if (posixMatch) {
      const quoted = extractQuotedArgument(rest, posixMatch[0].length);
      if (quoted && quoted.inner.trim()) {
        let qStart = posixMatch[0].length;
        while (qStart < rest.length && /\s/.test(rest[qStart])) qStart++;
        const shellResidual = [envPart, `${rest.slice(0, qStart)}""${rest.slice(quoted.endIdx)}`].filter(Boolean).join(' ').trim();
        if (!leafOnly) {
          out.push(seg);
        } else if (shellResidual) {
          out.push(shellResidual);
        }
        for (const sub of extractCommandSubstitutions(shellResidual)) {
          out.push(...unwrapSubshellCommands(sub, depth + 1, opts));
        }
        out.push(...unwrapSubshellCommands(quoted.inner, depth + 1, opts));
        continue;
      }
    }
    const winMatch = rest.match(WIN_SUBSHELL_PREFIX_RE);
    if (winMatch) {
      const quoted = extractQuotedArgument(rest, winMatch[0].length);
      if (quoted && quoted.inner.trim()) {
        let qStart = winMatch[0].length;
        while (qStart < rest.length && /\s/.test(rest[qStart])) qStart++;
        const shellResidual = [envPart, `${rest.slice(0, qStart)}""${rest.slice(quoted.endIdx)}`].filter(Boolean).join(' ').trim();
        if (!leafOnly) {
          out.push(seg);
        } else if (shellResidual) {
          out.push(shellResidual);
        }
        for (const sub of extractCommandSubstitutions(shellResidual)) {
          out.push(...unwrapSubshellCommands(sub, depth + 1, opts));
        }
        out.push(...unwrapSubshellCommands(quoted.inner, depth + 1, opts));
        continue;
      }
      const bare = rest.slice(winMatch[0].length).trim();
      if (bare) {
        if (!leafOnly) out.push(seg);
        out.push(...unwrapSubshellCommands(bare, depth + 1, opts));
        continue;
      }
    }
    out.push(seg);
    for (const sub of extractCommandSubstitutions(seg)) {
      out.push(...unwrapSubshellCommands(sub, depth + 1, opts));
    }
  }
  return out;
}

function isTrustedNodeToolSegment(head, unquotedSeg) {
  if (head.firstWord !== 'node' || SHELL_REDIRECT_RE.test(unquotedSeg) || UNQUOTED_SHELL_META_RE.test(unquotedSeg)) {
    return false;
  }
  const tokens = head.argsRest.trim().match(/"[^"]*"|'[^']*'|\S+/g) || [];
  for (const rawTok of tokens) {
    const tok = rawTok.replace(/^["']|["']$/g, '');
    if (tok === '-e' || tok === '--eval' || tok === '-p' || tok === '--print') return false;
    if (tok.startsWith('-')) continue;
    return /(?:^|[\\/])(?:studio-engine|studio-delivery-gate-hook)\.mjs$/i.test(tok);
  }
  return false;
}

function isTrustedInstallerSegment(head, unquotedSeg) {
  if (SHELL_REDIRECT_RE.test(unquotedSeg) || UNQUOTED_SHELL_META_RE.test(unquotedSeg)) return false;
  if (head.firstWord === 'npm' || head.firstWord === 'pnpm' || head.firstWord === 'yarn') {
    return /^(?:run\s+)?(?:install:studio|install:core|install:multi(?::all)?|update|uninstall:studio|uninstall:multi|rollback)(?:\s|$)/i.test(
      head.argsRest.trim(),
    );
  }
  if (head.firstWord === 'node') {
    const tokens = head.argsRest.trim().match(/"[^"]*"|'[^']*'|\S+/g) || [];
    for (const rawTok of tokens) {
      const tok = rawTok.replace(/^["']|["']$/g, '');
      if (tok === '-e' || tok === '--eval' || tok === '-p' || tok === '--print') return false;
      if (tok.startsWith('-')) continue;
      return /(?:^|[\\/])scripts[\\/](?:install|install-universal|update|uninstall)\.mjs$/i.test(tok);
    }
  }
  return false;
}

export function hasShellFileWriteOp(cmd) {
  const raw = String(cmd || '');
  if (!raw.trim()) return false;
  for (const seg of unwrapSubshellCommands(raw)) {
    if (SHELL_EXPLICIT_WRITE_RE.test(seg)) return true;
    if (SHELL_REDIRECT_RE.test(stripQuotedText(seg))) return true;
  }
  return false;
}

function isCodeProject(dir) {
  if (!dir || !existsSync(dir)) return false;
  return (
    CODE_PROJECT_MARKERS.some((m) => existsSync(join(dir, m))) ||
    existsSync(join(dir, '.agents', 'studio-project.json'))
  );
}

function resolveWorkspaceDir(payload) {
  const candidates = [];
  if (Array.isArray(payload?.workspacePaths)) {
    for (const w of payload.workspacePaths) if (w) candidates.push(String(w));
  }
  if (payload?.cwd) candidates.push(String(payload.cwd));
  for (const dir of candidates) {
    const abs = resolve(dir);
    if (existsSync(abs)) return abs;
  }
  return candidates[0] ? resolve(candidates[0]) : process.cwd();
}

function normalizePathKey(p) {
  return resolve(String(p || '')).replace(/\\/g, '/').toLowerCase();
}

export function resolveWorkspaceStatePath(workspaceDir) {
  const baseDir = process.env.STUDIO_GATE_STATE_DIR || STATE_FALLBACK_DIR || join(tmpdir(), 'studio-gate-states');
  mkdirSync(baseDir, { recursive: true });
  const wsHash = sha256Text(normalizePathKey(workspaceDir || process.cwd())).slice(0, 16);
  return join(baseDir, `ws-${wsHash}.json`);
}

function createEmptySubagentEntry() {
  return { lastOkAt: 0, count: 0, mutatedFilesAtAudit: [], lastTreeDigest: null, lastErrorAt: 0 };
}

function createEmptySubagents() {
  return {
    'pstack-architect': createEmptySubagentEntry(),
    'pstack-builder': createEmptySubagentEntry(),
    'pstack-comment-sicko': createEmptySubagentEntry(),
    'pstack-qa-monkey': createEmptySubagentEntry(),
  };
}

function createEmptyState(workspaceDir) {
  return {
    schema: 3,
    workspaceDir: workspaceDir || null,
    updatedAt: Date.now(),
    baselineTreeDigest: null,
    baselineCapturedAt: 0,
    cycleStartAt: 0,
    firstCodeMutatedAt: 0,
    codeMutatedAt: 0,
    mutatedFiles: [],
    lastBuildAt: 0,
    lastCandidateBuildAt: 0,
    lastCandidateBuildAtByPlatform: {},
    lastUnscopedCandidateBuildAt: 0,
    lastFormalReleaseAt: 0,
    formalReleaseTreeDigest: null,
    builtPlatforms: [],
    deliveredToDesktopAt: 0,
    deliveredTargets: [],
    lastLiveInstallAt: 0,
    intakeAt: 0,
    lastTaskId: null,
    freezePassedAt: 0,
    deliveryPassedAt: 0,
    anyTestPassedAt: 0,
    lastTestFailed: false,
    lastTestFailureReason: null,
    runtimeVerifyPassedAt: 0,
    runtimeVerifyPlatforms: {},
    visualInspections: {},
    lastRuntimeVerifyFailed: false,
    lastRuntimeVerifyFailure: null,
    invalidatedAt: 0,
    activeVerifyRun: null,
    subagents: createEmptySubagents(),
    bgSuspend: { count: 0, firstAt: 0, lastAt: 0, lastToolAt: 0 },
    circuitBreaker: {
      tripped: false,
      trippedAt: 0,
      totalTrips: 0,
      unresolvedBlockers: [],
      requiredPlatforms: [],
      failedPlatforms: [],
      passedPlatforms: [],
      pendingPlatforms: [],
      blockingReasons: [],
      treeDigest: null,
    },
    parentConversationId: null,
    knownSubagentConversationIds: [],
    subagentRoleByConvId: {},
    writerConversationIds: [],
    pendingSubagentCalls: [],
    lastGreenClearedAt: 0,
    stopBlockCount: 0,
    lastStopBlockFingerprint: null,
  };
}

function upsertSubagentRoleMap(state, entries) {
  if (!state.subagentRoleByConvId || typeof state.subagentRoleByConvId !== 'object') {
    state.subagentRoleByConvId = {};
  }
  let changed = false;
  for (const [cid, role] of entries) {
    if (typeof cid !== 'string' || !cid || typeof role !== 'string' || !role) continue;
    if (state.subagentRoleByConvId[cid] !== role) {
      state.subagentRoleByConvId[cid] = role;
      changed = true;
    }
  }
  const mapEntries = Object.entries(state.subagentRoleByConvId);
  if (mapEntries.length > MAX_SUBAGENT_CONV_MAP) {
    state.subagentRoleByConvId = Object.fromEntries(mapEntries.slice(-MAX_SUBAGENT_CONV_MAP));
    changed = true;
  }
  return changed;
}

export function loadGateState(statePath, workspaceDir) {
  const base = createEmptyState(workspaceDir);
  if (!existsSync(statePath)) return base;
  const parsed = safeJsonParse(readFileSync(statePath, 'utf8'), null);
  if (!parsed || typeof parsed !== 'object') return base;

  const merged = { ...base, ...parsed, schema: 3 };
  const rawSubs = parsed.subagents && typeof parsed.subagents === 'object' ? parsed.subagents : {};
  merged.subagents = createEmptySubagents();
  for (const role of CANONICAL_SUBAGENT_ROLES) {
    if (rawSubs[role] && typeof rawSubs[role] === 'object') {
      merged.subagents[role] = {
        ...createEmptySubagentEntry(),
        ...rawSubs[role],
        mutatedFilesAtAudit: Array.isArray(rawSubs[role].mutatedFilesAtAudit) ? [...rawSubs[role].mutatedFilesAtAudit] : [],
      };
    }
  }
  merged.bgSuspend = { ...base.bgSuspend, ...(parsed.bgSuspend && typeof parsed.bgSuspend === 'object' ? parsed.bgSuspend : {}) };
  const rawCb = parsed.circuitBreaker && typeof parsed.circuitBreaker === 'object' ? parsed.circuitBreaker : {};
  merged.circuitBreaker = {
    ...base.circuitBreaker,
    ...rawCb,
    unresolvedBlockers: Array.isArray(rawCb.unresolvedBlockers) ? [...rawCb.unresolvedBlockers] : [],
    requiredPlatforms: Array.isArray(rawCb.requiredPlatforms) ? [...rawCb.requiredPlatforms] : [],
    failedPlatforms: Array.isArray(rawCb.failedPlatforms) ? [...rawCb.failedPlatforms] : [],
    passedPlatforms: Array.isArray(rawCb.passedPlatforms) ? [...rawCb.passedPlatforms] : [],
    pendingPlatforms: Array.isArray(rawCb.pendingPlatforms) ? [...rawCb.pendingPlatforms] : [],
    blockingReasons: Array.isArray(rawCb.blockingReasons) ? [...rawCb.blockingReasons] : [],
  };
  merged.mutatedFiles = Array.isArray(parsed.mutatedFiles) ? [...parsed.mutatedFiles] : [];
  merged.builtPlatforms = Array.isArray(parsed.builtPlatforms) ? [...parsed.builtPlatforms] : [];
  merged.deliveredTargets = Array.isArray(parsed.deliveredTargets) ? [...parsed.deliveredTargets] : [];
  merged.lastLiveInstallAt = Number(parsed.lastLiveInstallAt || 0);
  merged.knownSubagentConversationIds = Array.isArray(parsed.knownSubagentConversationIds) ? [...parsed.knownSubagentConversationIds] : [];
  const rawRoleMap = parsed.subagentRoleByConvId && typeof parsed.subagentRoleByConvId === 'object' ? parsed.subagentRoleByConvId : {};
  merged.subagentRoleByConvId = {};
  upsertSubagentRoleMap(merged, Object.entries(rawRoleMap));
  merged.writerConversationIds = Array.isArray(parsed.writerConversationIds) ? [...parsed.writerConversationIds] : [];
  merged.pendingSubagentCalls = Array.isArray(parsed.pendingSubagentCalls)
    ? parsed.pendingSubagentCalls.filter((x) => x && typeof x === 'object' && Number(x.startedAt || 0) > 0)
    : [];
  merged.lastGreenClearedAt = Number(parsed.lastGreenClearedAt || 0);
  merged.runtimeVerifyPlatforms = parsed.runtimeVerifyPlatforms && typeof parsed.runtimeVerifyPlatforms === 'object' ? { ...parsed.runtimeVerifyPlatforms } : {};
  const rawVisualInspections =
    parsed.visualInspections && typeof parsed.visualInspections === 'object' && !Array.isArray(parsed.visualInspections)
      ? parsed.visualInspections
      : {};
  const validInspections = Object.entries(rawVisualInspections)
    .filter(
      ([sha, entry]) =>
        /^[0-9a-f]{64}$/i.test(sha) &&
        entry &&
        typeof entry === 'object' &&
        Number(entry.inspectedAt || 0) > 0,
    )
    .sort((a, b) => Number(a[1].inspectedAt || 0) - Number(b[1].inspectedAt || 0))
    .slice(-MAX_VISUAL_INSPECTIONS);
  merged.visualInspections = Object.fromEntries(
    validInspections.map(([sha, entry]) => [
      sha.toLowerCase(),
      {
        path: String(entry.path || ''),
        sha256: sha.toLowerCase(),
        inspectedAt: Number(entry.inspectedAt || 0),
        bySubagent: Boolean(entry.bySubagent),
        role: String(entry.role || 'pstack-mode'),
      },
    ]),
  );
  const rawBuildByPlat =
    parsed.lastCandidateBuildAtByPlatform && typeof parsed.lastCandidateBuildAtByPlatform === 'object'
      ? parsed.lastCandidateBuildAtByPlatform
      : {};
  merged.lastCandidateBuildAtByPlatform = {};
  for (const [k, v] of Object.entries(rawBuildByPlat)) {
    const norm = normalizeEvidencePlatformToken(k);
    const ts = Number(v || 0);
    if (norm && ts > 0) merged.lastCandidateBuildAtByPlatform[norm] = ts;
  }
  merged.lastUnscopedCandidateBuildAt = Number(parsed.lastUnscopedCandidateBuildAt || 0);

  if (merged.deliveredTargets.length > 0) {
    const validTargets = merged.deliveredTargets.filter((t) => isDesktopDeliveryCommand(t));
    merged.deliveredTargets = validTargets;
    if (validTargets.length === 0) merged.deliveredToDesktopAt = 0;
  }
  if (workspaceDir && merged.builtPlatforms.length > 0) {
    const realPlats = new Set(detectProjectRealPlatforms(workspaceDir, loadStudioProjectProfile(workspaceDir)));
    if (realPlats.size > 0) {
      merged.builtPlatforms = merged.builtPlatforms.filter((p) => realPlats.has(p));
    } else {
      merged.builtPlatforms = [];
      merged.lastCandidateBuildAt = 0;
      merged.lastCandidateBuildAtByPlatform = {};
      merged.lastUnscopedCandidateBuildAt = 0;
      merged.lastBuildAt = 0;
    }
  }

  if (!merged.lastCandidateBuildAt && merged.lastBuildAt > 0) {
    merged.lastCandidateBuildAt = merged.lastBuildAt;
  }
  merged.lastBuildAt = merged.lastCandidateBuildAt || 0;
  if (!merged.firstCodeMutatedAt && merged.codeMutatedAt > 0) {
    merged.firstCodeMutatedAt = merged.codeMutatedAt;
  }
  if (!merged.cycleStartAt) {
    const candidates = [merged.intakeAt, merged.firstCodeMutatedAt, merged.lastCandidateBuildAt].filter((t) => t > 0);
    if (candidates.length > 0) merged.cycleStartAt = Math.min(...candidates);
  }
  return merged;
}

export function saveGateState(statePath, state) {
  state.schema = 3;
  state.lastBuildAt = state.lastCandidateBuildAt || 0;
  state.updatedAt = Date.now();
  mkdirSync(dirname(statePath), { recursive: true });
  writeFileSync(statePath, JSON.stringify(state, null, 2) + '\n', 'utf8');
}

function logGateEvent(entry) {
  if (process.env.STUDIO_HOOK_DISABLE_LOG === '1') return;
  try {
    mkdirSync(dirname(DIAG_LOG), { recursive: true });
    appendFileSync(DIAG_LOG, JSON.stringify({ at: new Date().toISOString(), ...entry }) + '\n', 'utf8');
  } catch {}
}

function redactSensitiveText(raw) {
  return String(raw ?? '')
    .replace(/-----BEGIN [A-Z0-9 _-]+-----[\s\S]*?-----END [A-Z0-9 _-]+-----/g, '[REDACTED_PEM]')
    .replace(/-----BEGIN [A-Z0-9 _-]+-----[^\r\n]*/g, '[REDACTED_PEM]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{6,}/gi, 'Bearer ***')
    .replace(/\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|gho_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{16,})\b/g, '***')
    .replace(
      /(["']?\b(?:api[_-]?key|secret|passphrase|lease[_-]?token|token|password|passwd|signature|private[_-]?key)\b["']?\s*[:=]\s*["']?)([^\s"',;}\])&]+)/gi,
      '$1***',
    )
    .replace(
      /(--(?:api[_-]?key|secret|passphrase|lease[_-]?token|token|password|signature|private[_-]?key)(?:=|\s+)["']?)([^\s"']+)/gi,
      '$1***',
    )
    .replace(/(?:[A-Za-z]:[\\/]Users[\\/][^\\/\s"'`<>|]+|\/Users\/[^/\s"'`<>|]+|\/home\/[^/\s"'`<>|]+)/g, '<USER_HOME>');
}

export function scrubCollabText(raw, maxLen = 240) {
  let clean = redactSensitiveText(raw).replace(/[\t\r\n]+/g, ' ').replace(/\|/g, '｜').trim();
  if (maxLen > 0 && clean.length > maxLen) {
    clean = `${clean.slice(0, Math.max(1, maxLen - 1))}…`;
  }
  return clean;
}

function scrubCollabInline(raw, maxLen = 200) {
  let clean = redactSensitiveText(raw)
    .replace(/```/g, "'''")
    .replace(/[\t\r\n]+/g, ' ')
    .trim();
  if (maxLen > 0 && clean.length > maxLen) {
    clean = `${clean.slice(0, Math.max(1, maxLen - 1)).trimEnd()}…`;
  }
  return clean;
}

export function formatRoleDisplay(rawRole, state = null) {
  const raw = String(rawRole ?? '').trim();
  if (!raw) return ROLE_DISPLAY_MAP['pstack-mode'];
  if (state && typeof state === 'object') {
    if (state.parentConversationId && raw === state.parentConversationId) {
      return '👔 研发总管（主会话） (pstack-mode)';
    }
    const mappedRole = state.subagentRoleByConvId?.[raw];
    if (typeof mappedRole === 'string' && mappedRole.trim()) {
      return formatRoleDisplay(mappedRole, null);
    }
  }
  const key = raw.toLowerCase().replace(/^@/, '');
  if (ROLE_DISPLAY_MAP[key]) return ROLE_DISPLAY_MAP[key];
  const canon = normalizeSubagentRole(raw);
  if (canon && ROLE_DISPLAY_MAP[canon]) return ROLE_DISPLAY_MAP[canon];
  if (SINGLE_UUID_RE.test(raw)) {
    return `🤖 协作子智能体 (${raw.slice(0, 8)})`;
  }
  return scrubCollabInline(raw, 60) || ROLE_DISPLAY_MAP['pstack-mode'];
}

export function formatCollabBody(raw, maxLen = 600) {
  let clean = redactSensitiveText(raw)
    .replace(/\r\n|\r/g, '\n')
    .replace(/```/g, "'''")
    .replace(/\n{3,}/g, '\n\n')
    .trim();
  if (!clean) return '';
  if (maxLen > 0 && clean.length > maxLen) {
    clean = `${clean.slice(0, Math.max(1, maxLen - 1)).trimEnd()}…`;
  }
  return clean
    .split('\n')
    .map((line) => (line.trim() === '' ? '>' : `> ${line}`))
    .join('\n');
}

function formatCollabTimestamp(raw) {
  const text = String(raw ?? '').trim();
  if (!text) return new Date().toISOString().slice(0, 19).replace('T', ' ');
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(text)) return text;
  const isoMatch = text.match(/^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})/);
  if (isoMatch) return `${isoMatch[1]} ${isoMatch[2]}`;
  const parsed = new Date(text);
  if (!Number.isNaN(parsed.getTime())) {
    return parsed.toISOString().slice(0, 19).replace('T', ' ');
  }
  return scrubCollabInline(text, 64) || new Date().toISOString().slice(0, 19).replace('T', ' ');
}

export function formatCollabMessageBlock(entry = {}, state = null) {
  const effectiveState = state || entry.state || null;
  const ts = formatCollabTimestamp(entry.timestamp);
  const fromDisplay = formatRoleDisplay(entry.from || 'pstack-mode', effectiveState);
  const toDisplay = formatRoleDisplay(entry.to || 'all', effectiveState);
  const badge = scrubCollabInline(entry.badge || '💬 协作', 48) || '💬 协作';

  const rawTitle = entry.title != null ? String(entry.title).trim() : '';
  const rawMessage = entry.message != null ? String(entry.message).trim() : '';
  const rawAction = entry.action != null ? String(entry.action).trim() : '';

  const quoteLines = [];
  if (rawTitle || rawMessage) {
    const cleanTitle = rawTitle ? scrubCollabInline(rawTitle, 160) : '';
    const cleanBody = rawMessage ? formatCollabBody(rawMessage, 600) : '';
    if (cleanTitle) quoteLines.push(`> **${cleanTitle}**`);
    if (cleanBody) quoteLines.push(cleanBody);
  } else {
    const fallbackBody = formatCollabBody(rawAction || '-', 600);
    quoteLines.push(fallbackBody || '> -');
  }
  const quoteBlock = quoteLines.length > 0 ? quoteLines.join('\n') : '> -';

  const cleanDiff = scrubCollabInline(entry.diff ?? '', 200);
  const cleanConclusion = scrubCollabInline(entry.conclusion || '-', 160) || '-';

  const lines = [
    '',
    `### [${ts}] ${fromDisplay} → ${toDisplay} · ${badge}`,
    '',
    quoteBlock,
    '',
  ];
  if (cleanDiff && cleanDiff !== '-') {
    lines.push(`- ⚠️ **分歧 / 风险**：${cleanDiff}`);
  }
  lines.push(`- 📌 **结论**：${cleanConclusion}`);
  return `${lines.join('\n')}\n`;
}

export function sanitizeTsvCell(raw, maxLen = 240) {
  let clean = redactSensitiveText(raw).replace(/[\t\r\n]+/g, ' ').trim();
  if (maxLen > 0 && clean.length > maxLen) {
    clean = `${clean.slice(0, Math.max(1, maxLen - 1))}…`;
  }
  return /^[=+\-@]/.test(clean) ? `'${clean}` : clean;
}

export function canWriteAuditLedgers(workspaceDir) {
  if (process.env.STUDIO_DISABLE_COLLAB_LOG === '1') return false;
  if (!workspaceDir) return false;
  let root;
  try {
    root = resolve(workspaceDir);
  } catch {
    return false;
  }
  if (!existsSync(root) || FORBIDDEN_PRIVATE_PATH_RE.test(root)) return false;
  if (!isCodeProject(root)) return false;
  const hasProfile = existsSync(join(root, '.agents', 'studio-project.json'));
  const auditDir = join(root, '.audit');
  const hasAuditDir = existsSync(auditDir);
  if (!hasProfile && !hasAuditDir) return false;
  if (isExcludedOrPrivatePath(root, '.audit')) return false;

  if (hasAuditDir) {
    try {
      const st = lstatSync(auditDir);
      if (st.isSymbolicLink() || !st.isDirectory()) return false;
    } catch {
      return false;
    }
  }
  for (const name of ['agent_collab_log.md', 'decisions.tsv']) {
    const filePath = join(auditDir, name);
    try {
      const st = lstatSync(filePath);
      if (st.isSymbolicLink() || !st.isFile()) return false;
    } catch (err) {
      if (!err || err.code !== 'ENOENT') return false;
    }
  }
  return true;
}

export function appendCollabLog(workspaceDir, entry = {}) {
  try {
    if (!canWriteAuditLedgers(workspaceDir)) return false;
    const root = resolve(workspaceDir);
    const auditDir = join(root, '.audit');
    mkdirSync(auditDir, { recursive: true });
    const filePath = join(auditDir, 'agent_collab_log.md');
    let needsLeadingNewline = false;
    if (existsSync(filePath)) {
      const st = lstatSync(filePath);
      if (st.isSymbolicLink() || !st.isFile()) return false;
      if (st.size > 0) {
        const buf = Buffer.alloc(1);
        const fd = openSync(filePath, 'r');
        try {
          const bytesRead = readSync(fd, buf, 0, 1, st.size - 1);
          if (bytesRead > 0 && buf[0] !== 0x0a) needsLeadingNewline = true;
        } finally {
          closeSync(fd);
        }
      }
    } else {
      appendFileSync(filePath, COLLAB_LOG_HEADER, 'utf8');
    }
    const block = formatCollabMessageBlock(entry, entry.state || null);
    appendFileSync(filePath, (needsLeadingNewline ? '\n' : '') + block, 'utf8');
    return true;
  } catch (err) {
    logGateEvent({ event: 'collab-log-io-error', workspaceDir, error: err instanceof Error ? err.message : String(err) });
    return false;
  }
}

export function appendDecisionTsv(workspaceDir, entry = {}) {
  try {
    if (!canWriteAuditLedgers(workspaceDir)) return false;
    const root = resolve(workspaceDir);
    const auditDir = join(root, '.audit');
    mkdirSync(auditDir, { recursive: true });
    const filePath = join(auditDir, 'decisions.tsv');
    if (existsSync(filePath)) {
      const st = lstatSync(filePath);
      if (st.isSymbolicLink() || !st.isFile()) return false;
    } else {
      appendFileSync(filePath, DECISIONS_TSV_HEADER, 'utf8');
    }
    const ts = sanitizeTsvCell(entry.timestamp || new Date().toISOString(), 64) || new Date().toISOString();
    const agent = sanitizeTsvCell(entry.agent || 'pstack-mode', 64) || 'pstack-mode';
    const task = sanitizeTsvCell(entry.task || '-', 160) || '-';
    const decision = sanitizeTsvCell(entry.decision || '-', 240) || '-';
    const verifyCmd = sanitizeTsvCell(entry.verificationCmd ?? entry.verification_cmd ?? '-', 220) || '-';
    const result = sanitizeTsvCell(entry.result || '-', 120) || '-';
    appendFileSync(filePath, [ts, agent, task, decision, verifyCmd, result].join('\t') + '\n', 'utf8');
    return true;
  } catch (err) {
    logGateEvent({ event: 'decisions-tsv-io-error', workspaceDir, error: err instanceof Error ? err.message : String(err) });
    return false;
  }
}

function safeRecordCollab(label, fn) {
  try {
    fn();
  } catch (err) {
    logGateEvent({
      event: 'collab-ledger-error',
      label,
      error: err instanceof Error ? err.message : String(err),
    });
  }
}

function isWeakExecCommand(cmd) {
  if (!cmd || WEAK_NON_VERIFY_RE.test(cmd)) return true;
  const segs = unwrapSubshellCommands(cmd);
  if (segs.length === 0) return true;
  return segs.every((seg) => {
    const head = extractSegmentHead(seg);
    return !head.firstWord || WEAK_HEAD_FIRST_WORDS.has(head.firstWord);
  });
}

export function getRequiredFreshSince(state, platform = null) {
  const base = Math.max(state?.codeMutatedAt || 0, state?.invalidatedAt || 0);
  const normPlat = platform ? normalizeEvidencePlatformToken(platform) : null;
  const byPlat =
    state?.lastCandidateBuildAtByPlatform && typeof state.lastCandidateBuildAtByPlatform === 'object'
      ? state.lastCandidateBuildAtByPlatform
      : null;
  const hasScopedBuildMap = Boolean(byPlat && Object.keys(byPlat).length > 0);
  const unscopedTs = Number(state?.lastUnscopedCandidateBuildAt || 0);
  if (normPlat) {
    if (hasScopedBuildMap || unscopedTs > 0) {
      return Math.max(base, Number(byPlat?.[normPlat] || 0), unscopedTs);
    }
    return Math.max(base, state?.lastCandidateBuildAt || state?.lastBuildAt || 0);
  }
  return Math.max(base, state?.lastCandidateBuildAt || state?.lastBuildAt || 0);
}

function isTauriProject(root) {
  if (!root || !existsSync(root)) return false;
  return (
    existsSync(join(root, 'src-tauri', 'tauri.conf.json')) ||
    existsSync(join(root, 'app', 'src-tauri', 'tauri.conf.json')) ||
    existsSync(join(root, 'tauri.conf.json'))
  );
}

function loadStudioProjectProfile(root) {
  if (!root) return null;
  const p = join(root, '.agents', 'studio-project.json');
  if (!existsSync(p)) return null;
  return safeJsonParse(readFileSync(p, 'utf8'), null);
}

function detectPlatformsFromCargoWorkspace(root) {
  const plats = new Set();
  const cargoPath = join(root, 'Cargo.toml');
  if (!existsSync(cargoPath)) return plats;
  let raw = '';
  try {
    raw = readFileSync(cargoPath, 'utf8');
  } catch {
    return plats;
  }
  const stripped = raw
    .split(/\r?\n/)
    .map((line) => line.replace(/#.*$/, ''))
    .join('\n');
  const wsMatch = stripped.match(/\[workspace\]([\s\S]*?)(?=\n\s*\[|$)/i);
  if (!wsMatch) return plats;
  const membersMatch = wsMatch[1].match(/\bmembers\s*=\s*\[([\s\S]*?)\]/i);
  if (!membersMatch) return plats;
  const memberMatches = membersMatch[1].matchAll(/["']([^"']+)["']/g);
  for (const m of memberMatches) {
    const member = String(m[1] || '').trim();
    if (!member) continue;
    const norm = member.replace(/\\/g, '/').toLowerCase();
    const memberDir = join(root, member);
    if (
      /(?:^|[/_-])(?:android|mobile)(?:$|[/_-])/.test(norm) ||
      existsSync(join(memberDir, 'build.gradle')) ||
      existsSync(join(memberDir, 'build.gradle.kts')) ||
      existsSync(join(memberDir, 'AndroidManifest.xml'))
    ) {
      plats.add('android');
    }
    if (
      /(?:^|[/_-])(?:desktop|windows|win32|tauri|electron)(?:$|[/_-])/.test(norm) ||
      existsSync(join(memberDir, 'tauri.conf.json'))
    ) {
      plats.add('desktop');
    }
    if (/(?:^|[/_-])(?:server|backend)(?:$|[/_-])/.test(norm)) {
      plats.add('server');
    }
    if (/(?:^|\/)apps\/web(?:$|\/)/.test(norm)) {
      plats.add('web');
    }
  }
  return plats;
}

function hasGuiCsprojOrCmake(root) {
  let hasGuiCsproj = false;
  let hasGuiCmake = false;
  const scanDirs = [root];
  try {
    for (const ent of readdirSync(root, { withFileTypes: true })) {
      if (ent.isDirectory() && !GUI_SCAN_SKIP_DIRS.has(ent.name) && !ent.name.startsWith('.')) {
        scanDirs.push(join(root, ent.name));
      }
    }
  } catch {}
  for (const dir of scanDirs) {
    let ents = [];
    try {
      ents = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of ents) {
      if (!ent.isFile()) continue;
      if (!hasGuiCsproj && /\.csproj$/i.test(ent.name)) {
        try {
          const st = statSync(join(dir, ent.name));
          if (st.size <= 512 * 1024 && GUI_CSPROJ_UI_RE.test(readFileSync(join(dir, ent.name), 'utf8'))) {
            hasGuiCsproj = true;
          }
        } catch {}
      } else if (!hasGuiCmake && ent.name === 'CMakeLists.txt') {
        try {
          const st = statSync(join(dir, ent.name));
          if (st.size <= 512 * 1024 && GUI_CMAKE_UI_RE.test(readFileSync(join(dir, ent.name), 'utf8'))) {
            hasGuiCmake = true;
          }
        } catch {}
      }
    }
  }
  return { hasGuiCsproj, hasGuiCmake };
}

export function detectProjectGuiPlatformsLite(root, profile = null) {
  const guiPlats = new Set();
  if (!root || !existsSync(root)) return [];
  const resolvedProfile = profile && typeof profile === 'object' ? profile : loadStudioProjectProfile(root);

  for (const rel of [
    'src-tauri',
    'app/src-tauri',
    'apps/desktop/src-tauri',
    'tauri.conf.json',
    'src-tauri/tauri.conf.json',
    'pubspec.yaml',
    'app/pubspec.yaml',
    'apps/windows',
  ]) {
    if (existsSync(join(root, rel))) guiPlats.add('desktop');
  }

  const pkgPath = join(root, 'package.json');
  if (existsSync(pkgPath)) {
    const pkg = safeJsonParse(readFileSync(pkgPath, 'utf8'), null);
    const allDeps = {
      ...(pkg?.dependencies || {}),
      ...(pkg?.devDependencies || {}),
      ...(pkg?.optionalDependencies || {}),
    };
    for (const dep of Object.keys(allDeps)) {
      const ld = dep.toLowerCase();
      if (ld === 'electron' || ld === 'electron-builder' || ld.startsWith('@tauri-apps/')) {
        guiPlats.add('desktop');
      }
      if (GUI_WEB_PKG_DEPS.has(ld)) {
        guiPlats.add('web');
      }
    }
  }

  for (const cPath of [join(root, 'Cargo.toml'), join(root, 'src-tauri', 'Cargo.toml')]) {
    if (!existsSync(cPath)) continue;
    try {
      const st = statSync(cPath);
      if (st.size <= 512 * 1024 && GUI_CARGO_DESKTOP_RE.test(readFileSync(cPath, 'utf8'))) {
        guiPlats.add('desktop');
      }
    } catch {}
  }

  const { hasGuiCsproj, hasGuiCmake } = hasGuiCsprojOrCmake(root);
  if (hasGuiCsproj || hasGuiCmake) guiPlats.add('desktop');

  for (const rel of [
    'AndroidManifest.xml',
    'app/src/main/AndroidManifest.xml',
    'android/app/src/main/AndroidManifest.xml',
    'android',
    'app/android',
    'apps/android',
    'android/app/build.gradle',
    'android/app/build.gradle.kts',
    'src-tauri/gen/android',
    'app/src-tauri/gen/android',
  ]) {
    if (existsSync(join(root, rel))) guiPlats.add('android');
  }

  const iosDir = join(root, 'ios');
  if (existsSync(iosDir)) {
    try {
      if (readdirSync(iosDir, { withFileTypes: true }).some((e) => /\.(?:xcodeproj|xcworkspace)$/i.test(e.name))) {
        guiPlats.add('ios');
      }
    } catch {}
  }

  for (const rel of ['index.html', 'src/index.html', 'web/index.html', 'frontend/index.html', 'apps/web/index.html']) {
    if (existsSync(join(root, rel))) guiPlats.add('web');
  }
  for (const sub of ['', 'web', 'frontend', 'apps/web']) {
    for (const cfg of [
      'vite.config.js', 'vite.config.ts', 'vite.config.mjs', 'vite.config.cjs',
      'next.config.js', 'next.config.ts', 'next.config.mjs', 'next.config.cjs',
      'nuxt.config.js', 'nuxt.config.ts', 'nuxt.config.mjs', 'nuxt.config.cjs',
      'svelte.config.js', 'svelte.config.ts', 'svelte.config.mjs', 'svelte.config.cjs',
      'angular.json',
    ]) {
      if (existsSync(join(root, sub ? `${sub}/${cfg}` : cfg))) guiPlats.add('web');
    }
  }

  if (resolvedProfile) {
    const stackText = Array.isArray(resolvedProfile.techStack)
      ? resolvedProfile.techStack.join(' ')
      : String(resolvedProfile.techStack || '');
    if (GUI_TECH_DESKTOP_RE.test(stackText)) guiPlats.add('desktop');
    if (/\b(?:android|mobile)\b/i.test(stackText)) guiPlats.add('android');
    if (/\bios\b/i.test(stackText)) guiPlats.add('ios');

    const plats = Array.isArray(resolvedProfile.platforms) ? resolvedProfile.platforms : [];
    for (const p of plats) {
      const lp = String(p || '').trim().toLowerCase();
      if (lp === 'android' || lp === 'mobile') guiPlats.add('android');
      else if (lp === 'ios') guiPlats.add('ios');
      else if (lp === 'web' || lp === 'browser') guiPlats.add('web');
    }
  }

  return [...guiPlats].sort();
}

export function detectProjectRealPlatforms(root, profile = null) {
  const plats = new Set();
  if (!root || !existsSync(root)) return [];

  const profilePlats = Array.isArray(profile?.platforms)
    ? profile.platforms.map((p) => String(p || '').toLowerCase())
    : [];
  const profileStack = Array.isArray(profile?.techStack)
    ? profile.techStack.map((t) => String(t || '').toLowerCase())
    : [];

  for (const wsPlat of detectPlatformsFromCargoWorkspace(root)) {
    plats.add(wsPlat);
  }

  const hasAndroidFs =
    existsSync(join(root, 'android')) ||
    existsSync(join(root, 'app', 'android')) ||
    existsSync(join(root, 'apps', 'android')) ||
    existsSync(join(root, 'app', 'src-tauri', 'gen', 'android')) ||
    existsSync(join(root, 'src-tauri', 'gen', 'android')) ||
    existsSync(join(root, 'build.gradle')) ||
    existsSync(join(root, 'build.gradle.kts')) ||
    existsSync(join(root, 'app', 'build.gradle')) ||
    existsSync(join(root, 'app', 'build.gradle.kts')) ||
    existsSync(join(root, 'AndroidManifest.xml')) ||
    existsSync(join(root, 'app', 'src', 'main', 'AndroidManifest.xml'));
  const hasAndroidProfile =
    profilePlats.some((p) => p.includes('android') || p.includes('mobile')) ||
    profileStack.some((t) => t.includes('android') || t.includes('kotlin'));
  if (hasAndroidFs || hasAndroidProfile) plats.add('android');

  let pkg = null;
  const pkgPath = join(root, 'package.json');
  if (existsSync(pkgPath)) pkg = safeJsonParse(readFileSync(pkgPath, 'utf8'), null);
  const allDeps = { ...(pkg?.dependencies || {}), ...(pkg?.devDependencies || {}) };
  const depKeys = Object.keys(allDeps).map((k) => k.toLowerCase());
  const hasElectronOrTauriDep = depKeys.some((k) => k === 'electron' || k.startsWith('@tauri-apps/'));
  const { hasGuiCsproj } = hasGuiCsprojOrCmake(root);

  const hasDesktopFs =
    existsSync(join(root, 'src-tauri')) ||
    existsSync(join(root, 'app', 'src-tauri')) ||
    existsSync(join(root, 'apps', 'windows')) ||
    existsSync(join(root, 'tauri.conf.json')) ||
    existsSync(join(root, 'pubspec.yaml')) ||
    existsSync(join(root, 'app', 'pubspec.yaml')) ||
    hasElectronOrTauriDep ||
    hasGuiCsproj;
  const hasDesktopProfile =
    profilePlats.some((p) => p.includes('desktop')) ||
    profileStack.some((t) => /(?:tauri|electron|flutter|webview|wpf|winforms|qt)/i.test(t));
  if (hasDesktopFs || hasDesktopProfile) plats.add('desktop');

  const hasWebExplicit =
    profilePlats.some((p) => p === 'web' || p.includes('browser')) ||
    profileStack.some((t) => /(?:browser|web\b|next\.js|nuxt)/i.test(t)) ||
    Boolean(profile?.commands?.fullAcceptByPlatform?.web?.length);
  const hasWebFs =
    !plats.has('desktop') &&
    (existsSync(join(root, 'index.html')) ||
      existsSync(join(root, 'vite.config.ts')) ||
      existsSync(join(root, 'vite.config.js')) ||
      existsSync(join(root, 'next.config.js')) ||
      existsSync(join(root, 'next.config.mjs')) ||
      depKeys.some((k) => ['react', 'vue', 'svelte', 'next', 'nuxt', 'vite', '@angular/core'].includes(k)));
  if (hasWebExplicit || hasWebFs) plats.add('web');

  const hasServerFs =
    existsSync(join(root, 'server')) ||
    existsSync(join(root, 'backend')) ||
    existsSync(join(root, 'Dockerfile')) ||
    existsSync(join(root, 'docker-compose.yml'));
  const hasServerProfile =
    profilePlats.some((p) => p.includes('server') || p.includes('backend')) ||
    profileStack.some((t) => /(?:express|fastify|nestjs|fastapi|django|flask|spring)/i.test(t));
  if (hasServerFs || hasServerProfile) plats.add('server');

  const byPlatCfg = profile?.commands?.fullAcceptByPlatform;
  if (byPlatCfg && typeof byPlatCfg === 'object') {
    for (const p of ['desktop', 'android', 'web', 'server']) {
      const val = byPlatCfg[p];
      const hasCmd =
        (typeof val === 'string' && val.trim().length > 0) ||
        (Array.isArray(val) && val.some((c) => typeof c === 'string' && c.trim().length > 0));
      if (hasCmd) plats.add(p);
    }
  }
  for (const entry of collectRobotConfigEntries(profile)) {
    if (entry.platform && ['desktop', 'android', 'web', 'server'].includes(entry.platform)) {
      plats.add(entry.platform);
    }
  }

  return [...plats];
}

function classifySuiteTargetPlatforms(entryText) {
  const s = String(entryText || '').toLowerCase();
  const matched = [];
  if (/(?:android|mobile|apk|adb)/.test(s)) matched.push('android');
  if (/(?:desktop|windows|tauri|electron|win32)/.test(s)) matched.push('desktop');
  if (/(?:(?:^|[^a-z0-9])web(?=$|[^a-z0-9])|browser)/.test(s)) matched.push('web');
  if (SERVER_PLATFORM_TOKEN_RE.test(s)) matched.push('server');
  return matched;
}

function collectRobotConfigEntries(profile) {
  const robotCfg = profile?.commands?.robot;
  const entries = [];
  if (!robotCfg) return entries;
  const pushVal = (val, explicitPlat = null) => {
    if (typeof val === 'string' && val.trim()) {
      entries.push({ cmd: val.trim(), platform: explicitPlat });
    } else if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === 'string' && item.trim()) {
          entries.push({ cmd: item.trim(), platform: explicitPlat });
        }
      }
    }
  };
  if (typeof robotCfg === 'string' || Array.isArray(robotCfg)) {
    pushVal(robotCfg, null);
    return entries;
  }
  if (typeof robotCfg === 'object') {
    const platAlias = {
      all: null,
      general: null,
      desktop: 'desktop',
      windows: 'desktop',
      android: 'android',
      mobile: 'android',
      web: 'web',
      server: 'server',
    };
    for (const [k, v] of Object.entries(robotCfg)) {
      const lk = String(k || '').toLowerCase();
      if (Object.prototype.hasOwnProperty.call(platAlias, lk)) {
        pushVal(v, platAlias[lk]);
      }
    }
  }
  return entries;
}

function normalizeRelPosix(p) {
  return String(p || '')
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '')
    .replace(/\/+$/, '');
}

export function isExcludedOrPrivatePath(root, relOrAbs, excludedSensitivePaths = []) {
  const raw = String(relOrAbs || '');
  if (!raw) return false;
  if (FORBIDDEN_PRIVATE_PATH_RE.test(raw)) return true;
  const rel = root && isAbsolute(raw) ? relative(root, raw) : raw;
  const relPosix = normalizeRelPosix(rel);
  const relLower = relPosix.toLowerCase();
  const segs = relLower.split('/').filter(Boolean);
  if (segs.some((s) => BUILT_IN_PRIVATE_DIR_NAMES.has(s))) return true;
  for (const ex of Array.isArray(excludedSensitivePaths) ? excludedSensitivePaths : []) {
    const normEx = normalizeRelPosix(ex).toLowerCase();
    if (!normEx) continue;
    if (relLower === normEx || relLower.startsWith(`${normEx}/`) || segs.includes(normEx)) {
      return true;
    }
  }
  if (root && relPosix && !relPosix.startsWith('..') && !isAbsolute(relPosix)) {
    const rawSegs = relPosix.split('/').filter(Boolean);
    let cur = resolve(root);
    for (const seg of rawSegs) {
      cur = join(cur, seg);
      try {
        if (lstatSync(cur).isSymbolicLink()) return true;
      } catch {
        break;
      }
    }
  }
  return false;
}

export function scanRobotScriptsInDir(root, relDir, excludedSensitivePaths, out, depth = 0) {
  if (depth > 2) return;
  if (isExcludedOrPrivatePath(root, relDir, excludedSensitivePaths)) return;
  const absDir = join(root, ...relDir.split('/'));
  if (!existsSync(absDir)) return;
  let lst;
  try {
    lst = lstatSync(absDir);
  } catch {
    return;
  }
  if (lst.isSymbolicLink() || !lst.isDirectory()) return;
  let entries = [];
  try {
    entries = readdirSync(absDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  } catch {
    return;
  }
  for (const ent of entries) {
    const childRel = `${relDir}/${ent.name}`;
    if (ent.isSymbolicLink() || isExcludedOrPrivatePath(root, childRel, excludedSensitivePaths)) continue;
    if (ent.isDirectory()) {
      if (depth < 2 && !/^(?:node_modules|\.git|\.audit|target|dist|build|out|fixtures?|mocks?)$/i.test(ent.name)) {
        scanRobotScriptsInDir(root, childRel, excludedSensitivePaths, out, depth + 1);
      }
      continue;
    }
    if (!ent.isFile()) continue;
    if (ROBOT_EXCLUDED_FILE_RE.test(ent.name)) continue;
    if (SCRIPTS_ROBOT_FILE_RE.test(ent.name)) {
      out.push(childRel);
    }
  }
}

function stripScriptComments(content, ext = '') {
  let text = String(content || '');
  if (ext === '.py') {
    text = text.replace(/^[ \t]*(?:"""[\s\S]*?"""|'''[\s\S]*?''')[ \t]*$/gm, '');
  }
  text = text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/<#[\s\S]*?#>/g, '');
  return text
    .split(/\r?\n/)
    .map((line) => {
      let trimmed = line.trim();
      if (!trimmed) return '';
      if (/^@?echo\s+off$/i.test(trimmed)) return '';
      if (/^(?:::|REM\b)/i.test(trimmed)) return '';
      trimmed = trimmed.replace(/(?:\/\/|#).*$/, '').trim();
      return trimmed;
    })
    .filter(Boolean)
    .join('\n');
}

function loadPackageScripts(root) {
  if (!root) return {};
  const pkgPath = join(root, 'package.json');
  if (!existsSync(pkgPath)) return {};
  const pkg = safeJsonParse(readFileSync(pkgPath, 'utf8'), null);
  return pkg?.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
}

function extractNpmLikeScriptName(firstWord, argsRest) {
  if (!['npm', 'pnpm', 'yarn'].includes(firstWord)) return null;
  const tokens = tokenizeCommandArgs(argsRest);
  const nonFlag = [];
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok === '--') break;
    if (tok.startsWith('-')) {
      if (/^(?:--prefix|--cwd|-C|--workspace|-w|--filter|--dir)$/.test(tok)) i++;
      continue;
    }
    nonFlag.push(tok);
  }
  if (nonFlag.length === 0) return null;
  const first = nonFlag[0].toLowerCase();
  if (first === 'run' || first === 'run-script') {
    return nonFlag[1] || null;
  }
  if (first === 'test' || first === 't') return 'test';
  if (
    (firstWord === 'pnpm' || firstWord === 'yarn') &&
    !['exec', 'dlx', 'x', 'install', 'add', 'remove', 'ci', 'init', 'publish', 'pack', 'link', 'unlink', 'info', 'list', 'why'].includes(first)
  ) {
    return nonFlag[0];
  }
  return null;
}

const SKIP_FILTER_TOKEN_RE = /^(?:--?skip|--skip-tests|--test-skip-pattern|--testpathignorepatterns|--ignore|--ignore-glob|--exclude-test|--deselect|--grep-invert)(?:=|$)/i;
const BANNED_UNIT_RUNNERS = new Set([
  'vitest',
  'jest',
  'mocha',
  'ava',
  'tsc',
  'eslint',
  'biome',
  'ruff',
  'mypy',
  'flake8',
  'ktlint',
  'detekt',
]);
const PY_E2E_HINT_RE = /(?:e2e|robot|accept|ui[_-]probe|integration)/i;
const ROBOT_SCRIPT_INTERPRETERS = new Set(['node', 'tsx', 'ts-node', 'python', 'python3', 'py', 'bash', 'sh', 'zsh', 'pwsh', 'powershell']);
const NODE_VALUED_FLAGS = new Set(['-r', '--require', '--import', '--loader', '--experimental-loader', '--conditions', '-C', '--env-file', '--title', '--max-old-space-size', '--inspect-port', '--test-name-pattern']);
const CARGO_VALUED_FLAGS = new Set(['--manifest-path', '--target-dir', '--config', '--color', '-C', '-Z', '--target', '-p', '--package']);
const GO_VALUED_FLAGS = new Set(['-C']);
const FLUTTER_VALUED_FLAGS = new Set(['-d', '--device-id', '--flavor', '-t', '--target']);
const PY_VALUED_FLAGS = new Set(['-W', '-X', '--check-hash-based-pycs']);
const SHELL_SCRIPT_EXTS = new Set(['.sh', '.ps1', '.bat', '.cmd']);
const SHELL_BOILERPLATE_HEAD_RE = /^(?:set|export|cd|pushd|popd|mkdir|new-item|exit|return|if|then|else|elif|fi|for|do|done|while|try|catch|finally|param|function|setlocal|endlocal|chcp|\$[A-Za-z_]\w*|[A-Za-z_]\w*=)/i;

function unwrapCommandRunner(firstWord, rawHead, tokens) {
  let toolWord = firstWord;
  let rawToolHead = rawHead;
  let toolTokens = [...tokens];
  let wasWrapped = false;

  for (let depth = 0; depth < 6; depth++) {
    if (['env', 'command', 'sudo', 'time'].includes(toolWord)) {
      let idx = 0;
      while (idx < toolTokens.length) {
        const tok = toolTokens[idx];
        if (tok === '--') {
          idx++;
          break;
        }
        if (tok.startsWith('-')) {
          if (/^(?:-u|--unset|-C|--chdir|-S)$/.test(tok)) idx++;
          idx++;
          continue;
        }
        if (/^[A-Za-z_]\w*=/.test(tok)) {
          idx++;
          continue;
        }
        break;
      }
      if (idx < toolTokens.length) {
        rawToolHead = toolTokens[idx];
        toolWord = basename(rawToolHead).toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, '');
        toolTokens = toolTokens.slice(idx + 1);
        wasWrapped = true;
        continue;
      }
      break;
    }

    if (['npx', 'pnpx', 'bunx'].includes(toolWord)) {
      let idx = 0;
      while (idx < toolTokens.length) {
        const tok = toolTokens[idx];
        if (tok === '--') {
          idx++;
          break;
        }
        if (tok.startsWith('-')) {
          if (/^(?:-p|--package|-c|--call|--prefix|--workspace|-w)$/.test(tok)) idx++;
          idx++;
          continue;
        }
        break;
      }
      if (idx < toolTokens.length) {
        rawToolHead = toolTokens[idx];
        toolWord = basename(rawToolHead).toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, '');
        toolTokens = toolTokens.slice(idx + 1);
        wasWrapped = true;
        continue;
      }
      break;
    }

    if (['npm', 'pnpm', 'yarn'].includes(toolWord)) {
      let idx = 0;
      while (idx < toolTokens.length && toolTokens[idx].startsWith('-')) {
        if (/^(?:--prefix|--cwd|-C|--workspace|-w|--filter|--dir)$/.test(toolTokens[idx])) idx++;
        idx++;
      }
      const sub = (toolTokens[idx] || '').toLowerCase();
      if (sub === 'exec' || sub === 'dlx' || (toolWord === 'pnpm' && sub === 'x')) {
        let nextIdx = idx + 1;
        while (nextIdx < toolTokens.length && toolTokens[nextIdx] === '--') nextIdx++;
        if (nextIdx < toolTokens.length) {
          rawToolHead = toolTokens[nextIdx];
          toolWord = basename(rawToolHead).toLowerCase().replace(/\.(?:exe|cmd|bat)$/i, '');
          toolTokens = toolTokens.slice(nextIdx + 1);
          wasWrapped = true;
          continue;
        }
      }
    }
    break;
  }

  return { toolWord, rawToolHead, toolTokens, wasWrapped };
}

function findFirstSubcommand(tokens, valuedFlags, skipPlusToolchain = false) {
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (!tok) continue;
    if (tok === '--') return '';
    if (skipPlusToolchain && tok.startsWith('+')) continue;
    if (tok.startsWith('-')) {
      if (valuedFlags.has(tok) && !tok.includes('=')) i++;
      continue;
    }
    return tok;
  }
  return '';
}

function collectGradleTasksExcludingSkipped(tokens) {
  const active = [];
  const excluded = [];
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok === '-x' || tok === '--exclude-task') {
      if (tokens[i + 1]) excluded.push(tokens[++i]);
      continue;
    }
    if (tok.startsWith('--exclude-task=')) {
      excluded.push(tok.slice('--exclude-task='.length));
      continue;
    }
    if (tok.startsWith('-')) continue;
    active.push(tok);
  }
  return { active, excluded };
}

function isDirectValidE2eRunner(toolWord, toolTokens, segText) {
  if (toolWord === 'playwright') {
    const sub = findFirstSubcommand(toolTokens, new Set(['-c', '--config', '--project']));
    return sub.toLowerCase() === 'test';
  }
  if (toolWord === 'cypress') {
    const sub = findFirstSubcommand(toolTokens, new Set(['-C', '--config-file', '-P', '--project']));
    return sub.toLowerCase() === 'run';
  }
  if (toolWord === 'adb') {
    const nonFlags = [];
    for (let i = 0; i < toolTokens.length; i++) {
      const tok = toolTokens[i];
      if (/^(?:-s|-t|-H|-P|-L)$/.test(tok)) {
        i++;
        continue;
      }
      if (tok.startsWith('-')) continue;
      nonFlags.push(tok.toLowerCase());
    }
    return nonFlags[0] === 'shell' && nonFlags[1] === 'am' && nonFlags[2] === 'instrument';
  }
  if (toolWord === 'gradle' || toolWord === 'gradlew') {
    const { active } = collectGradleTasksExcludingSkipped(toolTokens);
    return active.some((t) => /^(?:[:a-z0-9_-]*:)?connected[a-z0-9_]*androidtest$/i.test(t));
  }
  if (toolWord === 'flutter') {
    const sub = findFirstSubcommand(toolTokens, FLUTTER_VALUED_FLAGS).toLowerCase();
    return sub === 'drive' || (sub === 'test' && /integration_test/i.test(segText));
  }
  if (toolWord === 'pytest') {
    return PY_E2E_HINT_RE.test(segText);
  }
  if (['python', 'python3', 'py'].includes(toolWord)) {
    for (let i = 0; i < toolTokens.length; i++) {
      const tok = toolTokens[i];
      if (PY_VALUED_FLAGS.has(tok)) {
        i++;
        continue;
      }
      if (tok === '-m' && toolTokens[i + 1]?.toLowerCase() === 'pytest') {
        return PY_E2E_HINT_RE.test(segText);
      }
      if (!tok.startsWith('-')) break;
    }
  }
  return false;
}

export function classifyVerifyCommand(cmdStr, commandArgs = [], root = '', profile = null, _depth = 0) {
  const raw = String(cmdStr || (Array.isArray(commandArgs) ? commandArgs.join(' ') : '') || '').trim();
  if (!raw) {
    return {
      ok: false,
      code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
      reason: '验证命令为空，无法作为有效真机/运行态验收命令',
    };
  }

  const pkgScripts = root ? loadPackageScripts(root) : {};
  const segments = unwrapSubshellCommands(raw);

  for (const seg of segments) {
    const head = extractSegmentHead(seg);
    if (!head.firstWord) continue;
    const rawTokens = tokenizeCommandArgs(head.argsRest);

    for (let i = 0; i < rawTokens.length; i++) {
      const tok = rawTokens[i];
      if (SKIP_FILTER_TOKEN_RE.test(tok)) {
        return {
          ok: false,
          code: 'CLI_SKIP_FILTER_REJECTED',
          reason: `禁止在验证命令中附带临时跳过过滤参数 (${tok})，严禁跳过测试项伪造全绿！`,
        };
      }
      if ((tok === '-x' || tok === '--exclude-task') && rawTokens[i + 1]) {
        const excludedTask = rawTokens[i + 1];
        if (/(?:^|:)(?:test[a-z0-9_]*|[a-z0-9_]*test|check|lint[a-z0-9_]*)$/i.test(excludedTask)) {
          return {
            ok: false,
            code: 'CLI_SKIP_FILTER_REJECTED',
            reason: `禁止使用 ${tok} ${excludedTask} 跳过测试执行！`,
          };
        }
      }
      if (tok.startsWith('--exclude-task=')) {
        const excludedTask = tok.slice('--exclude-task='.length);
        if (/(?:^|:)(?:test[a-z0-9_]*|[a-z0-9_]*test|check|lint[a-z0-9_]*)$/i.test(excludedTask)) {
          return {
            ok: false,
            code: 'CLI_SKIP_FILTER_REJECTED',
            reason: `禁止使用 ${tok} 跳过测试执行！`,
          };
        }
      }
      if ((tok === '-k' || tok === '-m') && rawTokens[i + 1] && /(?:^|[\s(])not(?:\s|$)/i.test(rawTokens[i + 1])) {
        return {
          ok: false,
          code: 'CLI_SKIP_FILTER_REJECTED',
          reason: `禁止使用 ${tok} "${rawTokens[i + 1]}" 临时排除测试用例！`,
        };
      }
    }

    const { toolWord, toolTokens } = unwrapCommandRunner(head.firstWord, head.rawHead, rawTokens);

    if (['npm', 'pnpm', 'yarn'].includes(toolWord)) {
      const scriptName = extractNpmLikeScriptName(toolWord, toolTokens.join(' '));
      if (scriptName) {
        if (scriptName === 'test' || scriptName === 't' || /^test:unit$/i.test(scriptName)) {
          return {
            ok: false,
            code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
            reason: `禁止使用 ${toolWord} ${scriptName} 单元测试命令冒充真机/运行态验收！`,
          };
        }
        const underlying = pkgScripts[scriptName];
        if (typeof underlying === 'string' && underlying.trim() && _depth < 4) {
          const subRes = classifyVerifyCommand(underlying, [], root, profile, _depth + 1);
          if (!subRes.ok) {
            return {
              ...subRes,
              reason: `脚本 ${toolWord} run ${scriptName} 底层命令 (${underlying}) 未通过校验：${subRes.reason}`,
            };
          }
        }
      }
    }

    if (toolWord === 'node') {
      for (let i = 0; i < toolTokens.length; i++) {
        const tok = toolTokens[i];
        if (tok === '--') break;
        if (tok === '-e' || tok === '--eval' || tok === '-p' || tok === '--print') {
          return {
            ok: false,
            code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
            subcode: 'INLINE_EVAL_REJECTED',
            reason: '禁止使用 node -e/--eval/-p 内联一行代码冒充真机运行验收，必须执行受管机器人脚本文件！',
          };
        }
        if (tok === '--test') {
          return {
            ok: false,
            code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
            reason: '禁止使用 node --test 纯单元测试冒充真机/运行态验收！',
          };
        }
        if (NODE_VALUED_FLAGS.has(tok) && !tok.includes('=')) {
          i++;
          continue;
        }
        if (!tok.startsWith('-')) break;
      }
    }

    if (['python', 'python3', 'py'].includes(toolWord)) {
      for (let i = 0; i < toolTokens.length; i++) {
        const tok = toolTokens[i];
        if (tok === '-c') {
          return {
            ok: false,
            code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
            subcode: 'INLINE_EVAL_REJECTED',
            reason: '禁止使用 python -c 内联代码冒充真机运行验收！',
          };
        }
        if (PY_VALUED_FLAGS.has(tok) && !tok.includes('=')) {
          i++;
          continue;
        }
        if (tok === '-m' && toolTokens[i + 1]) {
          const mod = toolTokens[i + 1].toLowerCase();
          if (['unittest', 'ruff', 'mypy', 'flake8'].includes(mod)) {
            return {
              ok: false,
              code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
              reason: `禁止使用 python -m ${mod} 纯单测或静态检查冒充真机运行验收！`,
            };
          }
          if (mod === 'pytest' && !PY_E2E_HINT_RE.test(seg)) {
            return {
              ok: false,
              code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
              reason: '禁止使用普通 pytest 单元测试冒充真机运行验收（需显式执行 e2e/robot/accept/ui_probe 套件）！',
            };
          }
          break;
        }
        if (!tok.startsWith('-')) break;
      }
    }

    if (toolWord === 'pwsh' || toolWord === 'powershell') {
      for (let i = 0; i < toolTokens.length; i++) {
        const tok = toolTokens[i];
        if (/^(?:-command|-c|-encodedcommand|-enc|-ec|-e)$/i.test(tok)) {
          return {
            ok: false,
            code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
            subcode: 'INLINE_EVAL_REJECTED',
            reason: `禁止使用 PowerShell ${tok} 内联/编码命令冒充真机运行验收，请使用 -File 执行真实机器人脚本！`,
          };
        }
        if (/^(?:-executionpolicy|-ep|-windowstyle|-w|-inputformat|-outputformat)$/i.test(tok)) {
          i++;
          continue;
        }
        if (/^-file$/i.test(tok)) break;
      }
    }

    if (['bash', 'sh', 'zsh'].includes(toolWord)) {
      for (let i = 0; i < toolTokens.length; i++) {
        const tok = toolTokens[i];
        if (tok === '-o' || tok === '+o') {
          i++;
          continue;
        }
        if (/^-[A-Za-z]*c$/.test(tok)) {
          return {
            ok: false,
            code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
            subcode: 'INLINE_EVAL_REJECTED',
            reason: `禁止使用 ${toolWord} ${tok} 内联一行命令冒充真机运行验收！`,
          };
        }
        if (!tok.startsWith('-')) break;
      }
    }

    if (toolWord === 'cargo') {
      const cargoSub = findFirstSubcommand(toolTokens, CARGO_VALUED_FLAGS, true).toLowerCase();
      if (['test', 't', 'check', 'c', 'clippy', 'fmt'].includes(cargoSub)) {
        return {
          ok: false,
          code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
          reason: `禁止使用 cargo ${cargoSub} 纯编译/单元测试冒充真机运行验收！`,
        };
      }
    }

    if (toolWord === 'gradle' || toolWord === 'gradlew') {
      const { active } = collectGradleTasksExcludingSkipped(toolTokens);
      const hasConnected = active.some((t) => /connected[a-z0-9_]*androidtest/i.test(t));
      const badTask = active.find((t) => /^(?:[:a-z0-9_-]*:)?(?:test[a-z0-9_]*unittest|test|check|lint[a-z0-9_]*)$/i.test(t));
      if (badTask && !hasConnected) {
        return {
          ok: false,
          code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
          reason: `禁止使用 gradlew ${badTask} 纯单测/静态检查冒充真机运行验收！`,
        };
      }
    }

    if (BANNED_UNIT_RUNNERS.has(toolWord)) {
      return {
        ok: false,
        code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
        reason: `禁止使用 ${toolWord} 纯单测/静态检查工具冒充真机运行验收！`,
      };
    }

    if (toolWord === 'go') {
      const goSub = findFirstSubcommand(toolTokens, GO_VALUED_FLAGS).toLowerCase();
      if (['test', 'vet'].includes(goSub)) {
        return {
          ok: false,
          code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
          reason: `禁止使用 go ${goSub} 纯单测/静态检查冒充真机运行验收！`,
        };
      }
    }

    if (toolWord === 'flutter') {
      const flSub = findFirstSubcommand(toolTokens, FLUTTER_VALUED_FLAGS).toLowerCase();
      if (flSub === 'analyze') {
        return {
          ok: false,
          code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
          reason: '禁止使用 flutter analyze 静态检查冒充真机运行验收！',
        };
      }
      if (flSub === 'test' && !/integration_test/i.test(seg)) {
        return {
          ok: false,
          code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
          reason: '禁止使用普通 flutter test（不含 integration_test）冒充真机运行验收！',
        };
      }
    }

    if (toolWord === 'pytest' && !PY_E2E_HINT_RE.test(seg)) {
      return {
        ok: false,
        code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
        reason: '禁止使用普通 pytest 单元测试冒充真机运行验收（需执行 e2e/robot/accept/ui_probe 套件）！',
      };
    }

    if (WEAK_HEAD_FIRST_WORDS.has(toolWord)) {
      return {
        ok: false,
        code: 'WEAK_COMMAND_REJECTED',
        reason: `禁止使用无实际验收能力的命令 (${toolWord}) 冒充真机运行验收！`,
      };
    }

    if (toolWord === 'adb') {
      const adbSub = findFirstSubcommand(toolTokens, new Set(['-s', '-t', '-H', '-P', '-L'])).toLowerCase();
      if (adbSub === 'devices' || adbSub === 'version' || (adbSub === 'forward' && toolTokens.includes('--list'))) {
        return {
          ok: false,
          code: 'WEAK_COMMAND_REJECTED',
          reason: `禁止使用 adb ${adbSub} 弱命令冒充真机运行验收！`,
        };
      }
    }

    const hasHelpOrVersion =
      toolTokens.some((t) => /^(?:--help|-h|--version)$/i.test(t)) ||
      (toolTokens.length === 1 && toolTokens[0] === '-v') ||
      toolTokens.some((t) => /^doctor$/i.test(t));
    if (hasHelpOrVersion) {
      return {
        ok: false,
        code: 'WEAK_COMMAND_REJECTED',
        reason: '禁止用 doctor / --help / --version 等弱命令冒充真机运行验收！',
      };
    }
  }

  return { ok: true };
}

function extractScriptPathFromSingleSegment(seg) {
  const head = extractSegmentHead(seg);
  if (!head.firstWord) return null;
  const rawTokens = tokenizeCommandArgs(head.argsRest);
  const { toolWord, rawToolHead, toolTokens } = unwrapCommandRunner(head.firstWord, head.rawHead, rawTokens);

  if (/\.(?:mjs|js|cjs|ts|py|sh|ps1|bat|cmd)$/i.test(rawToolHead)) {
    return rawToolHead;
  }
  if (!ROBOT_SCRIPT_INTERPRETERS.has(toolWord)) {
    return null;
  }
  for (let i = 0; i < toolTokens.length; i++) {
    const tok = toolTokens[i];
    if (/^(?:-File|-f)$/i.test(tok) && toolTokens[i + 1]) {
      return toolTokens[i + 1];
    }
    if (tok.startsWith('-')) {
      if (
        NODE_VALUED_FLAGS.has(tok) ||
        PY_VALUED_FLAGS.has(tok) ||
        /^(?:-ExecutionPolicy|-ep|-WindowStyle|--project|--config|--out|--report|--output|-o)$/i.test(tok)
      ) {
        i++;
      }
      continue;
    }
    if (/\.(?:mjs|js|cjs|ts|py|sh|ps1|bat|cmd)$/i.test(tok)) {
      return tok;
    }
    break;
  }
  return null;
}

function auditShellWrapperScriptBody(absPath, body, root, profile) {
  const ext = extname(absPath).toLowerCase();
  if (!SHELL_SCRIPT_EXTS.has(ext)) return { ok: true };
  const lines = body
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !SHELL_BOILERPLATE_HEAD_RE.test(l));
  if (lines.length === 0) {
    return { ok: false, code: 'EMPTY_ROBOT_SCRIPT', reason: `壳脚本无有效执行语句: ${basename(absPath)}` };
  }
  let validRuntimeLines = 0;
  let firstBannedRes = null;
  for (const line of lines) {
    const res = classifyVerifyCommand(line, [], root, profile);
    if (!res.ok) {
      if (res.code === 'CLI_SKIP_FILTER_REJECTED') return res;
      if (res.code === 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY' && !firstBannedRes) {
        firstBannedRes = res;
      }
      continue;
    }
    validRuntimeLines++;
  }
  if (firstBannedRes && validRuntimeLines === 0) {
    return {
      ok: false,
      code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
      reason: `壳脚本 ${basename(absPath)} 主体仅执行单元测试/受限命令，禁止套壳冒充真机机器人（${firstBannedRes.reason}）`,
    };
  }
  return { ok: true };
}

export function validateRobotSuiteEntry(root, entryCmd, pkgScripts = null, profile = null, _depth = 0) {
  const entry = String(entryCmd || '').trim();
  if (!entry) {
    return { ok: false, entry, code: 'INVALID_ROBOT_ENTRY', reason: '机器人配置条目为空' };
  }
  if (_depth > 4) {
    return { ok: false, entry, code: 'INVALID_ROBOT_ENTRY', reason: '机器人脚本嵌套展开过深' };
  }

  const cls = classifyVerifyCommand(entry, [], root, profile);
  if (!cls.ok) {
    return { ok: false, entry, code: cls.code, subcode: cls.subcode || null, reason: cls.reason };
  }

  const scripts = pkgScripts && typeof pkgScripts === 'object' ? pkgScripts : loadPackageScripts(root);
  const segs = unwrapSubshellCommands(entry);
  if (segs.length === 0) {
    return { ok: false, entry, code: 'INVALID_ROBOT_ENTRY', reason: '机器人配置条目无可解析命令' };
  }

  let validatedAny = false;
  let lastScriptPath = null;
  let lastResolvedCmd = null;

  for (const seg of segs) {
    const head = extractSegmentHead(seg);
    if (!head.firstWord) continue;
    const rawTokens = tokenizeCommandArgs(head.argsRest);

    if (['npm', 'pnpm', 'yarn'].includes(head.firstWord)) {
      const scriptName = extractNpmLikeScriptName(head.firstWord, head.argsRest);
      if (scriptName !== null) {
        if (!scriptName || typeof scripts[scriptName] !== 'string' || !scripts[scriptName].trim()) {
          return {
            ok: false,
            entry,
            code: 'SCRIPT_NOT_FOUND',
            reason: `package.json 中不存在脚本 "${scriptName || entry}"`,
          };
        }
        const sub = validateRobotSuiteEntry(root, scripts[scriptName], scripts, profile, _depth + 1);
        if (!sub.ok) {
          return { ...sub, entry, resolvedCmd: scripts[scriptName] };
        }
        validatedAny = true;
        lastScriptPath = sub.scriptPath || null;
        lastResolvedCmd = scripts[scriptName];
        continue;
      }
    }

    const { toolWord, toolTokens } = unwrapCommandRunner(head.firstWord, head.rawHead, rawTokens);

    if (isDirectValidE2eRunner(toolWord, toolTokens, seg)) {
      const maybeFile = extractScriptPathFromSingleSegment(seg);
      if (maybeFile && root) {
        const absMaybe = isAbsolute(maybeFile) ? resolve(maybeFile) : resolve(root, maybeFile);
        if (existsSync(absMaybe) && !lstatSync(absMaybe).isSymbolicLink() && statSync(absMaybe).isFile()) {
          lastScriptPath = absMaybe;
        }
      }
      validatedAny = true;
      continue;
    }

    const scriptRel = extractScriptPathFromSingleSegment(seg);
    if (!scriptRel) {
      return {
        ok: false,
        entry,
        code: 'INVALID_ROBOT_ENTRY',
        reason: `机器人条目 "${entry}" 中的命令段 (${seg}) 既非合法 E2E 运行器，也未通过受控解释器执行脚本文件`,
      };
    }

    const fileName = basename(scriptRel);
    if (ROBOT_EXCLUDED_FILE_RE.test(fileName)) {
      return {
        ok: false,
        entry,
        code: 'UNIT_TEST_CANNOT_FAKE_RUNTIME_VERIFY',
        reason: `禁止将单测/临时探针文件 (${fileName}) 登记为全功能验收机器人`,
      };
    }

    if (!root) {
      return { ok: false, entry, code: 'SCRIPT_NOT_FOUND', reason: '缺少项目根目录无法核验机器人脚本' };
    }

    const excludedPaths = Array.isArray(profile?.excludedSensitivePaths) ? profile.excludedSensitivePaths : [];
    if (isExcludedOrPrivatePath(root, scriptRel, excludedPaths)) {
      return {
        ok: false,
        entry,
        code: 'FORBIDDEN_ROBOT_PATH',
        reason: `机器人脚本路径 (${scriptRel}) 落在受保护私密目录或符号链接中`,
      };
    }

    const absPath = isAbsolute(scriptRel) ? resolve(scriptRel) : resolve(root, scriptRel);
    let lst;
    try {
      lst = lstatSync(absPath);
    } catch {
      return {
        ok: false,
        entry,
        code: 'SCRIPT_NOT_FOUND',
        reason: `机器人脚本文件不存在: ${scriptRel}`,
      };
    }
    if (lst.isSymbolicLink() || !lst.isFile()) {
      return {
        ok: false,
        entry,
        code: 'SCRIPT_NOT_FOUND',
        reason: `机器人脚本不是普通可执行文件: ${scriptRel}`,
      };
    }

    const body = stripScriptComments(readFileSync(absPath, 'utf8'), extname(absPath).toLowerCase());
    if (!body) {
      return {
        ok: false,
        entry,
        code: 'EMPTY_ROBOT_SCRIPT',
        reason: `机器人脚本文件为空壳（去注释/空白后无有效代码）: ${scriptRel}`,
      };
    }

    const shellAudit = auditShellWrapperScriptBody(absPath, body, root, profile);
    if (!shellAudit.ok) {
      return { ok: false, entry, code: shellAudit.code, reason: shellAudit.reason };
    }

    validatedAny = true;
    lastScriptPath = absPath;
  }

  if (!validatedAny) {
    return { ok: false, entry, code: 'INVALID_ROBOT_ENTRY', reason: `机器人条目 "${entry}" 未包含有效可执行验收入口` };
  }
  return {
    ok: true,
    entry,
    ...(lastResolvedCmd ? { resolvedCmd: lastResolvedCmd } : {}),
    scriptPath: lastScriptPath,
  };
}

export function discoverFullAcceptSuitesByPlatform(root, profile = null) {
  const result = {
    all: [],
    general: [],
    byPlatform: { desktop: [], android: [], web: [], server: [] },
  };
  if (!root || !existsSync(root)) return result;

  const pushUnique = (arr, item) => {
    const s = String(item || '').trim();
    if (s && !arr.includes(s)) arr.push(s);
  };

  const registerEntry = (entry, explicitPlat = null) => {
    const s = String(entry || '').trim();
    if (!s) return;
    pushUnique(result.all, s);
    if (explicitPlat && result.byPlatform[explicitPlat]) {
      pushUnique(result.byPlatform[explicitPlat], s);
      return;
    }
    const inferred = classifySuiteTargetPlatforms(s);
    if (inferred.length === 1 && result.byPlatform[inferred[0]]) {
      pushUnique(result.byPlatform[inferred[0]], s);
    } else {
      pushUnique(result.general, s);
    }
  };

  const byPlatCfg = profile?.commands?.fullAcceptByPlatform;
  if (byPlatCfg && typeof byPlatCfg === 'object') {
    for (const plat of ['desktop', 'android', 'web', 'server']) {
      for (const item of Array.isArray(byPlatCfg[plat]) ? byPlatCfg[plat] : []) {
        registerEntry(item, plat);
      }
    }
  }

  for (const item of collectRobotConfigEntries(profile)) {
    registerEntry(item.cmd, item.platform);
  }

  const explicit = [
    ...(Array.isArray(profile?.commands?.fullAccept) ? profile.commands.fullAccept : []),
    ...(Array.isArray(profile?.commands?.accept) ? profile.commands.accept : []),
  ];
  for (const item of explicit) registerEntry(item);

  const pkgScripts = loadPackageScripts(root);
  for (const [name, cmdVal] of Object.entries(pkgScripts)) {
    if (FULL_ACCEPT_SCRIPT_NAME_RE.test(name) || /e2e-robot|accept-robot|full-accept/i.test(String(cmdVal || ''))) {
      const inferred = classifySuiteTargetPlatforms(`${name} ${cmdVal}`);
      registerEntry(`npm run ${name}`, inferred.length === 1 ? inferred[0] : null);
    }
  }

  const excludedPaths = Array.isArray(profile?.excludedSensitivePaths) ? profile.excludedSensitivePaths : [];
  const discoveredFiles = [];
  for (const dirName of ROBOT_SCAN_SAFE_DIRS) {
    scanRobotScriptsInDir(root, dirName, excludedPaths, discoveredFiles, 0);
  }
  for (const relFile of discoveredFiles) {
    registerEntry(relFile);
  }

  return result;
}

export function discoverFullAcceptSuites(root, profile = null) {
  return discoverFullAcceptSuitesByPlatform(root, profile).all;
}

export function resolveProjectRobotReadiness(root, profile = null, requiredPlats = [], realPlatforms = null) {
  const emptySuite = {
    all: [],
    general: [],
    byPlatform: { desktop: [], android: [], web: [], server: [] },
  };
  if (!root || !isCodeProject(root)) {
    return {
      status: 'NOT_REQUIRED',
      missingPlatforms: [],
      invalidEntries: [],
      validEntries: [],
      suiteInfo: emptySuite,
      targets: [],
      reason: 'NOT_CODE_PROJECT',
    };
  }

  const actualRealPlatforms = Array.isArray(realPlatforms) ? realPlatforms : detectProjectRealPlatforms(root, profile);
  const rawSuiteInfo = discoverFullAcceptSuitesByPlatform(root, profile);
  const pkgScripts = loadPackageScripts(root);
  const validSuiteInfo = {
    all: [],
    general: [],
    byPlatform: { desktop: [], android: [], web: [], server: [] },
  };
  const invalidEntries = [];
  const validationCache = new Map();

  const checkEntry = (entry) => {
    if (validationCache.has(entry)) return validationCache.get(entry);
    const res = validateRobotSuiteEntry(root, entry, pkgScripts, profile);
    validationCache.set(entry, res);
    if (!res.ok) {
      invalidEntries.push({ entry, code: res.code, reason: res.reason });
    }
    return res;
  };

  const pushUnique = (arr, v) => {
    if (v && !arr.includes(v)) arr.push(v);
  };

  for (const g of rawSuiteInfo.general) {
    if (checkEntry(g).ok) {
      pushUnique(validSuiteInfo.general, g);
      pushUnique(validSuiteInfo.all, g);
    }
  }
  for (const plat of ['desktop', 'android', 'web', 'server']) {
    for (const item of rawSuiteInfo.byPlatform[plat] || []) {
      if (checkEntry(item).ok) {
        pushUnique(validSuiteInfo.byPlatform[plat], item);
        pushUnique(validSuiteInfo.all, item);
      }
    }
  }

  const normReqPlats = (Array.isArray(requiredPlats) ? requiredPlats : []).filter((p) =>
    ['desktop', 'android', 'web', 'server'].includes(p),
  );
  const effectivePlats = normReqPlats.length > 0 ? normReqPlats : actualRealPlatforms;
  const targets = getFullAcceptCheckTargets(validSuiteInfo, normReqPlats, actualRealPlatforms);

  if (validSuiteInfo.all.length === 0) {
    const missingPlatforms = effectivePlats.length > 0 ? [...effectivePlats] : ['all'];
    const invalidHint =
      invalidEntries.length > 0
        ? `；无效条目(${invalidEntries.map((x) => `${x.entry}:${x.code}`).join(', ')})`
        : '';
    return {
      status: 'MISSING_ROBOT',
      code: 'MISSING_FULL_ACCEPT_ROBOT',
      missingPlatforms,
      invalidEntries,
      validEntries: [],
      suiteInfo: validSuiteInfo,
      targets: [],
      reason: `缺少有效的全功能检测机器人（缺失端: ${missingPlatforms.join(', ')}${invalidHint}）`,
    };
  }

  if (effectivePlats.length > 0 && validSuiteInfo.general.length === 0) {
    const missingPlatforms = effectivePlats.filter((p) => (validSuiteInfo.byPlatform[p] || []).length === 0);
    if (missingPlatforms.length > 0) {
      return {
        status: 'MISSING_ROBOT',
        code: 'MISSING_FULL_ACCEPT_ROBOT',
        missingPlatforms,
        invalidEntries,
        validEntries: [...validSuiteInfo.all],
        suiteInfo: validSuiteInfo,
        targets,
        reason: `以下平台缺少有效的全功能检测机器人：${missingPlatforms.join(', ')}`,
      };
    }
  }

  return {
    status: 'READY',
    missingPlatforms: [],
    invalidEntries,
    validEntries: [...validSuiteInfo.all],
    suiteInfo: validSuiteInfo,
    targets,
  };
}

function escapeRegExp(str) {
  return String(str || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function expandCommandForSuiteMatch(cmd, pkgScripts, depth = 0) {
  const out = [];
  const raw = String(cmd || '').trim();
  if (!raw) return out;
  out.push(raw);
  if (depth >= 3 || !pkgScripts || typeof pkgScripts !== 'object') return out;
  const head = extractSegmentHead(raw);
  if (['npm', 'pnpm', 'yarn'].includes(head.firstWord)) {
    const scriptName = extractNpmLikeScriptName(head.firstWord, head.argsRest);
    const underlying = scriptName ? pkgScripts[scriptName] : null;
    if (typeof underlying === 'string' && underlying.trim()) {
      out.push(...expandCommandForSuiteMatch(underlying, pkgScripts, depth + 1));
    }
  }
  return out;
}

function commandMatchesSuiteList(cmdStr, suites, pkgScripts = null) {
  const cmdVariants = expandCommandForSuiteMatch(cmdStr, pkgScripts)
    .map((c) => c.replace(/\\/g, '/').toLowerCase())
    .filter(Boolean);
  if (cmdVariants.length === 0) return false;
  for (const s of suites || []) {
    const suiteVariants = expandCommandForSuiteMatch(s, pkgScripts);
    for (const sv of suiteVariants) {
      const token = sv.replace(/\\/g, '/').toLowerCase();
      if (!token) continue;
      const tokenRe = new RegExp(`(?:^|[\\s"'=])${escapeRegExp(token)}(?:$|[\\s"'])`, 'i');
      for (const lower of cmdVariants) {
        if (tokenRe.test(lower)) return true;
        if (token.startsWith('npm run ')) {
          const scriptName = token.slice('npm run '.length).trim();
          if (scriptName && new RegExp(`(?:^|[\\s"'=])${escapeRegExp(scriptName)}(?:$|[\\s"'])`, 'i').test(lower)) {
            return true;
          }
        }
      }
    }
  }
  return false;
}

function commandMatchesFullAcceptSuite(cmdStr, fullSuites, pkgScripts = null) {
  if (!cmdStr || AD_HOC_LOCAL_PROBE_RE.test(cmdStr) || WEAK_NON_VERIFY_RE.test(cmdStr)) return false;
  if (FULL_ACCEPT_CMD_MARKER_RE.test(cmdStr)) return true;
  return commandMatchesSuiteList(cmdStr, fullSuites, pkgScripts);
}

function hasOfficialVerifyOrProbe(root, profile, fullSuites) {
  if ((fullSuites || []).length > 0) return true;
  const verifyCmds = Array.isArray(profile?.commands?.verify) ? profile.commands.verify : [];
  if (verifyCmds.some((c) => c && !/\b(?:lint|typecheck|doctor)\b/i.test(String(c)))) return true;
  const scriptsDir = join(root, 'scripts');
  if (existsSync(scriptsDir)) {
    try {
      if (readdirSync(scriptsDir).some((f) => /^(?:verify-[a-z0-9_-]+|ui-probe[a-z0-9_-]*)\.(?:mjs|js|ts|py|sh|ps1)$/i.test(f))) {
        return true;
      }
    } catch {}
  }
  return false;
}

function getToolName(payload) {
  return String(payload?.toolCall?.name || payload?.tool_name || payload?.toolName || '').toLowerCase();
}

function getToolArgs(payload) {
  return payload?.toolCall?.args || payload?.tool_input || payload?.toolInput || {};
}

function getConversationId(payload) {
  return String(payload?.conversationId || payload?.session_id || '');
}

function prunePendingSubagents(state, now = Date.now()) {
  if (!Array.isArray(state.pendingSubagentCalls)) {
    state.pendingSubagentCalls = [];
    return;
  }
  state.pendingSubagentCalls = state.pendingSubagentCalls.filter(
    (item) => item && Number(item.startedAt || 0) > 0 && now - Number(item.startedAt || 0) <= PENDING_SUBAGENT_TTL_MS,
  );
}

function hasActivePendingSubagent(state, now = Date.now()) {
  prunePendingSubagents(state, now);
  return state.pendingSubagentCalls.length > 0;
}

function getCommandList(args) {
  if (!args || typeof args !== 'object') return [];
  if (Array.isArray(args.commands)) {
    return args.commands.map((c) => String(c?.command || '')).filter(Boolean);
  }
  const single = String(args.CommandLine || args.commandLine || args.command || '');
  return single ? [single] : [];
}

function extractEditedPaths(args, workspaceDir) {
  const out = [];
  for (const key of ['Path', 'path', 'TargetFile', 'file_path']) {
    if (typeof args?.[key] === 'string' && args[key].trim()) out.push(args[key].trim());
  }
  if (Array.isArray(args?.edits)) {
    for (const e of args.edits) {
      if (e && typeof e.path === 'string' && e.path.trim()) out.push(e.path.trim());
    }
  }
  return out.map((p) => {
    const abs = isAbsolute(p) ? resolve(p) : resolve(workspaceDir || process.cwd(), p);
    const rel = workspaceDir ? relative(workspaceDir, abs).replace(/\\/g, '/') : abs.replace(/\\/g, '/');
    return { raw: p, abs, rel };
  });
}

function isScratchOrAuditPath(relOrAbs) {
  const norm = String(relOrAbs || '').replace(/\\/g, '/').toLowerCase();
  if (!norm) return true;
  if (norm === '.audit' || norm.startsWith('.audit/') || norm.includes('/.audit/')) return true;
  if (norm.includes('/.gemini/antigravity/brain/') || norm.includes('/scratch/')) return true;
  if (norm.startsWith('../') || norm.startsWith('..')) return true;
  return false;
}

const BUILD_GENERATED_PATH_RE =
  /(?:^|\/)(?:src-tauri\/gen\/(?:schemas(?:\/|$)|android\/(?:\.gradle(?:\/|$)|build(?:\/|$)|app\/build(?:\/|$)|app\/src\/main\/assets(?:\/|$)|app\/src\/main\/jniLibs(?:\/|$)|(?:app\/)?(?:tauri\.properties|gradle\.properties|local\.properties|build\.gradle\.kts|tauri\.build\.gradle\.kts|settings\.gradle\.kts)$)|apple\/(?:build(?:\/|$)|DerivedData(?:\/|$)))|(?:node_modules|\.gradle|src-tauri\/target|target\/(?:debug|release|aarch64-[^/]+|armv7-[^/]+|x86_64-[^/]+)|__pycache__|\.next|\.nuxt|\.svelte-kit|\.vite)(?:\/|$))/i;

export function isBuildGeneratedPath(relOrAbs) {
  const norm = String(relOrAbs || '').replace(/\\/g, '/').replace(/^\.\//, '');
  if (!norm) return false;
  return BUILD_GENERATED_PATH_RE.test(norm);
}

function isSubstantiveCodePath(relPath) {
  if (isScratchOrAuditPath(relPath) || isBuildGeneratedPath(relPath)) return false;
  const ext = extname(relPath).toLowerCase();
  if (NON_CODE_DOC_EXTS.has(ext)) return false;
  return CODE_EXT_RE.test(relPath) || !ext;
}

function detectPlatformFromText(text) {
  const s = String(text || '');
  const plats = new Set();
  if (/(?:android|apk|aab|adb\b|gradle|mobile|autotest|手机)/i.test(s)) plats.add('android');
  if (/(?:tauri\s+build|cargo\s+(?:build|b|rustc)|\.exe\b|ui-probe|webview2|desktop|windows|src-tauri|桌面)/i.test(s)) plats.add('desktop');
  if (/(?:(?:^|[^a-z0-9])web(?=$|[^a-z0-9])|playwright|cypress|browser|localhost:\d+)/i.test(s)) plats.add('web');
  if (SERVER_PLATFORM_TOKEN_RE.test(s)) plats.add('server');
  return [...plats];
}

function detectPlatformFromPath(relPath) {
  const s = String(relPath || '').replace(/\\/g, '/').toLowerCase();
  const plats = new Set();
  if (/(?:android|kotlin|gradle|\.kt$)/i.test(s)) plats.add('android');
  if (/(?:src-tauri|\.rs$|electron|desktop|(?:^|\/)apps\/windows(?:\/|$))/i.test(s)) plats.add('desktop');
  if (SERVER_PLATFORM_TOKEN_RE.test(s)) plats.add('server');
  return [...plats];
}

function isPassiveShellContextSegment(head, seg) {
  const text = String(seg || '');
  if (/\$\(|`|[<>]/.test(text)) return false;
  if (!head.firstWord) return true;
  if (SHELL_PASSIVE_CONTEXT_FIRST_WORDS.has(head.firstWord)) return true;
  if (head.firstWord === 'set' && !/[|&;<>]/.test(text)) return true;
  if (/^[A-Za-z_]\w*=\S*$/.test(head.rawHead) && !head.argsRest.trim()) return true;
  if (/^\$env:[A-Za-z_]\w*$/i.test(head.rawHead) && /^\s*=/.test(head.argsRest)) return true;
  return false;
}

function buildInspectableCommandText(head) {
  const { envPart, rawHead, firstWord, argsRest } = head;
  let inspectedArgs = argsRest;
  if (INTERPRETER_FIRST_WORDS.has(firstWord) || firstWord === 'start-process' || firstWord === 'msiexec') {
    inspectedArgs = argsRest.replace(
      /(["'])([^"'\r\n]+\.(?:ps1|sh|py|mjs|js|cjs|ts|bat|cmd|exe|msi|msix|iss|nsi|apk|aab))\1/gi,
      '$2',
    );
  }
  return `${envPart} ${rawHead} ${stripQuotedText(inspectedArgs)}`.trim();
}

export function classifyBuildOrReleaseCommand(cmd, profile = null) {
  const raw = String(cmd || '').trim();
  if (!raw) {
    return {
      kind: 'none',
      strictNoOverride: false,
      platforms: [],
      scopedSinglePlatform: null,
      hasUnscopedReleaseSegment: false,
      executableSegmentCount: 0,
    };
  }

  const releaseCfg = Array.isArray(profile?.commands?.release) ? profile.commands.release.map((c) => String(c || '').trim().toLowerCase()).filter(Boolean) : [];
  const candidateCfg = Array.isArray(profile?.commands?.candidateBuild) ? profile.commands.candidateBuild.map((c) => String(c || '').trim().toLowerCase()).filter(Boolean) : [];

  let best = { kind: 'none', strictNoOverride: false, platforms: [] };
  const allPlats = new Set();
  let hasUnscopedReleaseSegment = false;
  let hasUnsafeScopedSyntax = /\$\(|`/.test(raw) || /[<>]/.test(stripQuotedText(raw));
  let executableSegmentCount = 0;

  for (const seg of unwrapSubshellCommands(raw)) {
    if (/\$\(|`/.test(seg) || /[<>]/.test(stripQuotedText(seg))) {
      hasUnsafeScopedSyntax = true;
    }
    const head = extractSegmentHead(seg);
    const { firstWord, argsRest } = head;
    if (isPassiveShellContextSegment(head, seg)) continue;

    executableSegmentCount++;

    if (isSafeReadOnlySegment(head, seg)) continue;
    if (firstWord === 'git') {
      const gitSub = stripQuotedText(argsRest).trim().split(/\s+/).find((tok) => tok && !tok.startsWith('-'));
      if (!gitSub || NON_BUILD_GIT_SUBCMDS.has(gitSub.toLowerCase())) continue;
    }
    if (firstWord === 'node') {
      const unquotedNode = stripQuotedText(argsRest);
      if (/(?:^|\s)(?:--test|-e|--eval|-p|--print)(?:\s|$)/.test(unquotedNode)) continue;
    }

    const inspectText = buildInspectableCommandText(head);
    const inspectLower = inspectText.toLowerCase();

    const segPlats = [...new Set([...detectPlatformFromText(inspectText), ...detectPlatformFromText(seg)])];
    const matchesCfgRelease = releaseCfg.some((rc) => inspectLower.includes(rc));
    const matchesCfgCandidate = candidateCfg.some((cc) => inspectLower.includes(cc));

    let segKind = 'none';
    let strictNoOverride = false;

    if (matchesCfgRelease || HARD_FORMAL_RELEASE_RE.test(inspectText)) {
      segKind = 'formal_release';
      strictNoOverride = true;
    } else if (GRAY_BUILD_SCRIPT_RE.test(inspectText)) {
      if (matchesCfgCandidate || (CANDIDATE_FLAG_RE.test(inspectText) && !RELEASE_FLAG_RE.test(inspectText))) {
        segKind = 'candidate_build';
      } else {
        segKind = 'formal_release';
        strictNoOverride = false;
      }
    } else if (matchesCfgCandidate || CANDIDATE_BUILD_RE.test(inspectText)) {
      segKind = 'candidate_build';
    }

    if (segKind !== 'none') {
      for (const p of segPlats) allPlats.add(p);
      if (
        segKind === 'formal_release' &&
        (segPlats.length === 0 || MULTI_PLATFORM_RELEASE_RE.test(inspectText) || MULTI_PLATFORM_RELEASE_RE.test(seg))
      ) {
        hasUnscopedReleaseSegment = true;
      }
      if (
        (segKind === 'formal_release' && best.kind !== 'formal_release') ||
        (segKind === 'formal_release' && strictNoOverride && !best.strictNoOverride) ||
        (segKind === 'candidate_build' && best.kind === 'none')
      ) {
        best = { kind: segKind, strictNoOverride, platforms: [...allPlats] };
      }
    }
  }

  const platforms = [...allPlats];
  const scopedSinglePlatform =
    best.kind === 'formal_release' &&
    !hasUnscopedReleaseSegment &&
    !hasUnsafeScopedSyntax &&
    platforms.length === 1 &&
    executableSegmentCount === 1
      ? platforms[0]
      : null;

  return {
    ...best,
    platforms,
    scopedSinglePlatform,
    hasUnscopedReleaseSegment,
    executableSegmentCount,
  };
}

export function resolveFormalReleaseTargetPlatforms(buildCls, workspaceDir, profile, state, fp, realPlatforms = null) {
  if (buildCls?.scopedSinglePlatform) {
    return [buildCls.scopedSinglePlatform];
  }
  const actualReal = Array.isArray(realPlatforms) ? realPlatforms : detectProjectRealPlatforms(workspaceDir, profile);
  let relPlats = (Array.isArray(buildCls?.platforms) ? buildCls.platforms : []).filter(
    (p) => actualReal.length === 0 || actualReal.includes(p),
  );
  if (relPlats.length === 0) relPlats = computeRequiredPlatforms(workspaceDir, profile, state, fp);
  if (relPlats.length === 0) relPlats = [...actualReal];
  return relPlats;
}

function unquoteJsonScalar(raw) {
  if (typeof raw !== 'string') return raw;
  const trimmed = raw.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    const parsed = safeJsonParse(trimmed, null);
    if (typeof parsed === 'string') return parsed;
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

export function normalizeSubagentRole(raw) {
  const s = String(unquoteJsonScalar(raw) || '').trim().toLowerCase().replace(/^@/, '');
  if (CANONICAL_SUBAGENT_ROLES.has(s)) return s;
  const m = s.match(/\b(pstack-(?:architect|builder|comment-sicko|qa-monkey))\b/);
  if (m && CANONICAL_SUBAGENT_ROLES.has(m[1])) return m[1];
  return null;
}

function extractSubagentRoleFromArgs(args) {
  if (!args || typeof args !== 'object') return null;
  for (const key of ['TypeName', 'SubagentType', 'subagent_type', 'subagentType', 'agent', 'role', 'Role', 'name']) {
    const role = normalizeSubagentRole(args[key]);
    if (role) return role;
  }
  return null;
}

export function resolveTranscriptPath(payload) {
  const explicit = payload?.transcriptPath || payload?.transcript_path;
  if (typeof explicit === 'string' && explicit.trim() && existsSync(explicit.trim())) {
    return explicit.trim();
  }
  if (process.env.STUDIO_GATE_STATE_DIR) return null;
  const convId = getConversationId(payload);
  if (!convId || !SINGLE_UUID_RE.test(convId)) return null;
  const fallback = join(GEMINI_DIR, 'antigravity', 'brain', convId, '.system_generated', 'logs', 'transcript.jsonl');
  return existsSync(fallback) ? fallback : null;
}

function inspectTranscriptIdentity(payload) {
  const tp = resolveTranscriptPath(payload);
  if (!tp) return { hasTranscript: false, hasUserInput: false, hasParentMessage: false };
  let chunk = '';
  let fd = -1;
  try {
    fd = openSync(tp, 'r');
    const buf = Buffer.alloc(TRANSCRIPT_SNIFF_BYTES);
    const bytesRead = readSync(fd, buf, 0, TRANSCRIPT_SNIFF_BYTES, 0);
    chunk = buf.subarray(0, bytesRead).toString('utf8');
  } catch {
    return { hasTranscript: false, hasUserInput: false, hasParentMessage: false };
  } finally {
    if (fd !== -1) {
      try { closeSync(fd); } catch {}
    }
  }
  const lines = chunk.split(/\r?\n/).filter((l) => l.trim()).slice(0, TRANSCRIPT_SNIFF_LINES);
  let hasUserInput = false;
  let hasParentMessage = false;
  for (const line of lines) {
    const step = safeJsonParse(line, null);
    if (step && typeof step === 'object') {
      if (step.source === 'USER_EXPLICIT' || step.type === 'USER_INPUT') {
        hasUserInput = true;
      }
      if (
        step.source === 'SYSTEM' &&
        step.type === 'SYSTEM_MESSAGE' &&
        typeof step.content === 'string' &&
        TRANSCRIPT_MSG_RE.test(step.content)
      ) {
        hasParentMessage = true;
      }
    } else {
      const head = line.slice(0, 1200);
      if (/"source"\s*:\s*"USER_EXPLICIT"|"type"\s*:\s*"USER_INPUT"/.test(head)) {
        hasUserInput = true;
      }
      if (
        /"source"\s*:\s*"SYSTEM"/.test(head) &&
        /"type"\s*:\s*"SYSTEM_MESSAGE"/.test(head) &&
        TRANSCRIPT_MSG_RE.test(head)
      ) {
        hasParentMessage = true;
      }
    }
  }
  return { hasTranscript: true, hasUserInput, hasParentMessage };
}

export function isSubagentFromTranscript(payload) {
  const info = inspectTranscriptIdentity(payload);
  return info.hasTranscript && !info.hasUserInput && info.hasParentMessage;
}

export function isParentSessionFromTranscript(payload) {
  const info = inspectTranscriptIdentity(payload);
  return info.hasTranscript && info.hasUserInput;
}

export function syncSubagentsFromTranscript(state, payload, fp) {
  const tp = resolveTranscriptPath(payload);
  if (!tp) return false;
  let raw = '';
  try {
    raw = readFileSync(tp, 'utf8');
  } catch {
    return false;
  }

  const pendingDispatches = [];
  const childRoleMap = new Map();
  const discoveredChildIds = new Set();
  const roleReplies = new Map();
  const minValidTs = Number(state.lastGreenClearedAt || 0);

  for (const line of raw.split(/\r?\n/)) {
    if (
      !line ||
      (!line.includes('PLANNER_RESPONSE') &&
        !line.includes('Created the following subagent:') &&
        !line.includes('[Message]'))
    ) {
      continue;
    }
    const step = safeJsonParse(line, null);
    if (!step || typeof step !== 'object') continue;

    if (step.type === 'PLANNER_RESPONSE' && Array.isArray(step.tool_calls)) {
      const dispatchedAt = Date.parse(step.created_at || '') || 0;
      for (const tc of step.tool_calls) {
        const tcName = String(tc?.name || '').toLowerCase();
        if (!SUBAGENT_TOOL_NAMES.has(tcName)) continue;
        const role = extractSubagentRoleFromArgs(tc?.args);
        pendingDispatches.push({ role, dispatchedAt });
      }
      continue;
    }

    if (
      step.type === 'GENERIC' &&
      typeof step.content === 'string' &&
      step.content.includes('Created the following subagent:')
    ) {
      const idMatch = step.content.match(/"conversationId"\s*:\s*"([0-9a-f-]{8,})"/i);
      if (idMatch) {
        const childId = idMatch[1];
        discoveredChildIds.add(childId);
        const disp = pendingDispatches.shift();
        if (disp?.role) {
          childRoleMap.set(childId, disp);
        }
      }
      continue;
    }

    if (step.source === 'SYSTEM' && step.type === 'SYSTEM_MESSAGE' && typeof step.content === 'string') {
      const msgMatch = step.content.match(TRANSCRIPT_MSG_RE);
      if (!msgMatch) continue;
      const senderId = msgMatch[2];
      const disp = childRoleMap.get(senderId);
      if (!disp?.role) continue;
      const replyAt = Date.parse(msgMatch[1]) || Date.parse(step.created_at || '') || disp.dispatchedAt || 0;
      if (replyAt <= 0 || replyAt <= minValidTs) continue;
      const cur = roleReplies.get(disp.role) || {
        maxReplyAt: 0,
        minDispatchedAt: Infinity,
        senders: new Set(),
      };
      cur.maxReplyAt = Math.max(cur.maxReplyAt, replyAt);
      if (disp.dispatchedAt > 0) {
        cur.minDispatchedAt = Math.min(cur.minDispatchedAt, disp.dispatchedAt);
      }
      cur.senders.add(senderId);
      roleReplies.set(disp.role, cur);
    }
  }

  let mutated = false;
  if (discoveredChildIds.size > 0) {
    const mergedIds = [...new Set([...(state.knownSubagentConversationIds || []), ...discoveredChildIds])].slice(-60);
    if (mergedIds.length !== (state.knownSubagentConversationIds || []).length) {
      state.knownSubagentConversationIds = mergedIds;
      mutated = true;
    }
  }
  if (childRoleMap.size > 0) {
    if (upsertSubagentRoleMap(state, [...childRoleMap.entries()].map(([cid, disp]) => [cid, disp?.role]))) {
      mutated = true;
    }
  }

  const curSubstantive = [...new Set([...(state.mutatedFiles || []), ...(fp?.codeChangedFiles || [])])]
    .map((f) => String(f || '').replace(/\\/g, '/'))
    .filter(isSubstantiveCodePath)
    .sort();

  for (const [role, stats] of roleReplies.entries()) {
    const entry = state.subagents[role] || createEmptySubagentEntry();
    const prevOkAt = Number(entry.lastOkAt || 0);
    if (stats.maxReplyAt > prevOkAt) {
      entry.lastOkAt = stats.maxReplyAt;
      entry.count = Math.max(Number(entry.count || 0), stats.senders.size);
      entry.lastTreeDigest = fp?.digest || entry.lastTreeDigest || null;
      if (
        role === 'pstack-comment-sicko' &&
        stats.maxReplyAt >= Number(state.firstCodeMutatedAt || 0)
      ) {
        entry.mutatedFilesAtAudit = curSubstantive;
      }
      if (
        role === 'pstack-architect' &&
        Number.isFinite(stats.minDispatchedAt) &&
        stats.minDispatchedAt > 0 &&
        (!state.cycleStartAt || stats.minDispatchedAt < state.cycleStartAt)
      ) {
        state.cycleStartAt = stats.minDispatchedAt;
      }
      state.subagents[role] = entry;
      mutated = true;
    }
  }

  return mutated;
}

function collectIdsFromValue(val, outSet, depth = 0) {
  if (depth > 4 || val === null || val === undefined) return;
  if (typeof val === 'string') {
    const parsed = safeJsonParse(val, null);
    if (parsed && typeof parsed === 'object') {
      collectIdsFromValue(parsed, outSet, depth + 1);
    }
    const kvMatches = val.matchAll(/(?:conversation[_-]?id|subagentConversationId|agent[_-]?id)["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{6,})/gi);
    for (const m of kvMatches) outSet.add(m[1]);
    const uuids = val.match(UUID_RE) || [];
    for (const u of uuids) outSet.add(u);
    return;
  }
  if (Array.isArray(val)) {
    for (const item of val.slice(0, 20)) collectIdsFromValue(item, outSet, depth + 1);
    return;
  }
  if (typeof val === 'object') {
    for (const key of ['conversationId', 'conversation_id', 'subagentConversationId', 'agentId', 'agent_id', 'childConversationId']) {
      if (typeof val[key] === 'string' && val[key].trim()) outSet.add(val[key].trim());
    }
    for (const nested of ['data', 'result', 'output', 'content', 'response', 'metadata']) {
      if (val[nested] !== undefined) collectIdsFromValue(val[nested], outSet, depth + 1);
    }
  }
}

function extractSubagentConversationIds(payload) {
  const ids = new Set();
  const parentId = getConversationId(payload);
  for (const src of [
    payload?.toolResponse,
    payload?.tool_response,
    payload?.toolResult,
    payload?.result,
    payload?.output,
    payload?.toolCall?.result,
    payload?.toolCall?.output,
  ]) {
    collectIdsFromValue(src, ids);
  }
  if (parentId) ids.delete(parentId);
  return [...ids];
}

function hasSubagentResultError(payload) {
  if (payload?.error && String(payload.error).trim()) return true;
  for (const src of [
    payload?.toolResponse,
    payload?.tool_response,
    payload?.toolResult,
    payload?.result,
    payload?.toolCall?.result,
  ]) {
    if (src && typeof src === 'object' && (src.ok === false || src.isError === true)) return true;
  }
  return false;
}

export function captureWorkspaceGitFingerprint(root) {
  if (!root || !existsSync(join(root, '.git'))) {
    return { isGit: false, head: null, digest: null, codeChangedFiles: [] };
  }
  try {
    const headRun = spawnSync('git', ['-C', root, 'rev-parse', 'HEAD'], {
      encoding: 'utf8',
      timeout: 2000,
      windowsHide: true,
    });
    const head = headRun.status === 0 ? (headRun.stdout || '').trim() : 'UNBORN';
    const stRun = spawnSync('git', ['-C', root, '-c', 'core.quotepath=false', 'status', '--porcelain=v1', '-uall'], {
      encoding: 'utf8',
      timeout: 2500,
      windowsHide: true,
    });
    if (stRun.status !== 0) {
      return { isGit: true, head, digest: null, codeChangedFiles: [] };
    }
    const lines = (stRun.stdout || '')
      .split(/\r?\n/)
      .filter((line) => line && !/^(?:\?\?|..)\s+"?\.audit(?:\/|"|$)/i.test(line));
    const items = [];
    const codeChangedFiles = [];
    for (const line of lines.slice(0, 400)) {
      const status = line.slice(0, 2);
      let rel = line.slice(3).trim();
      if (rel.includes(' -> ')) rel = rel.split(' -> ').pop().trim();
      rel = rel.replace(/^"|"$/g, '').replace(/\\/g, '/');
      if (!rel || !isSubstantiveCodePath(rel)) continue;
      codeChangedFiles.push(rel);
      const full = join(root, rel);
      let fileSig = 'DELETED';
      try {
        const st = statSync(full);
        if (st.isFile()) {
          if (st.size <= 131072) {
            fileSig = `${st.size}:${createHash('sha256').update(readFileSync(full)).digest('hex').slice(0, 16)}`;
          } else {
            fileSig = `${st.size}:${Math.floor(st.mtimeMs)}`;
          }
        } else if (st.isDirectory()) {
          fileSig = 'DIR';
        }
      } catch {}
      items.push(`${status}|${rel}|${fileSig}`);
    }
    items.sort();
    const digest = sha256Text(`${head}\n${items.join('\n')}`);
    return { isGit: true, head, digest, codeChangedFiles };
  } catch {
    return { isGit: true, head: null, digest: null, codeChangedFiles: [] };
  }
}

export function ensureWorkspaceBaseline(workspaceDir) {
  if (!workspaceDir || !isCodeProject(workspaceDir)) return null;
  const statePath = resolveWorkspaceStatePath(workspaceDir);
  const state = loadGateState(statePath, workspaceDir);
  const fp = captureWorkspaceGitFingerprint(workspaceDir);
  if (!state.baselineTreeDigest && fp.digest) {
    state.baselineTreeDigest = fp.digest;
    state.baselineCapturedAt = Date.now();
    saveGateState(statePath, state);
  }
  return { statePath, state, fp };
}

function estimateChangedLines(root, substantiveFiles, fp) {
  if (!root || substantiveFiles.length === 0) return 0;
  const countedFiles = new Set();
  let total = 0;

  if (fp?.isGit && existsSync(join(root, '.git'))) {
    const diffArgs = fp.head && fp.head !== 'UNBORN'
      ? ['-C', root, 'diff', '--numstat', 'HEAD']
      : ['-C', root, 'diff', '--numstat'];
    const diffRun = spawnSync('git', diffArgs, { encoding: 'utf8', timeout: 2500, windowsHide: true });
    if (diffRun.status === 0 && diffRun.stdout) {
      for (const line of diffRun.stdout.split(/\r?\n/)) {
        const m = line.match(/^(\d+|-)\t(\d+|-)\t(.+)$/);
        if (!m) continue;
        const rel = m[3].trim().replace(/^"|"$/g, '').replace(/\\/g, '/');
        if (!isSubstantiveCodePath(rel)) continue;
        countedFiles.add(rel);
        const add = m[1] === '-' ? 10 : Number(m[1]);
        const del = m[2] === '-' ? 10 : Number(m[2]);
        total += add + del;
      }
    }
  }

  for (const rel of substantiveFiles) {
    if (countedFiles.has(rel)) continue;
    const full = join(root, rel);
    try {
      const st = statSync(full);
      if (!st.isFile()) continue;
      if (st.size <= 256 * 1024) {
        const lines = readFileSync(full, 'utf8').split(/\r?\n/).filter((l) => l.length > 0).length;
        total += lines;
      } else {
        total += Math.ceil(st.size / 40);
      }
    } catch {}
  }

  return total;
}

function extractModuleKey(relPath) {
  const segs = String(relPath || '').replace(/\\/g, '/').split('/').filter(Boolean);
  if (segs.length <= 1) return '(root)';
  if ((segs[0] === 'app' || segs[0] === 'packages') && segs.length >= 3) {
    return `${segs[0]}/${segs[1]}`;
  }
  return segs[0];
}

export function computeRequiredPlatforms(root, profile, state, fp, contract = null) {
  const realPlatforms = detectProjectRealPlatforms(root, profile);
  const required = new Set();

  for (const p of state?.builtPlatforms || []) {
    if (realPlatforms.length > 0) {
      if (realPlatforms.includes(p)) required.add(p);
    } else if ((state?.deliveredToDesktopAt || 0) > 0 && p === 'desktop') {
      required.add(p);
    }
  }

  if ((state?.deliveredToDesktopAt || 0) > 0) {
    const targetsBlob = (state.deliveredTargets || []).join(' ');
    const targetPlats = detectPlatformFromText(targetsBlob);
    if (targetPlats.includes('android') && !targetPlats.includes('desktop')) {
      required.add('android');
    } else {
      required.add('desktop');
    }
  }

  const changedFiles = [...new Set([...(state?.mutatedFiles || []), ...(fp?.codeChangedFiles || [])])]
    .map((f) => String(f || '').replace(/\\/g, '/'))
    .filter(isSubstantiveCodePath);

  const clientPlatforms = realPlatforms.filter((p) => p === 'desktop' || p === 'android' || p === 'web');

  for (const f of changedFiles) {
    const pathPlats = detectPlatformFromPath(f);
    for (const p of pathPlats) {
      if (realPlatforms.includes(p)) required.add(p);
    }
    if (SHARED_FRONTEND_PATH_RE.test(f) && pathPlats.length === 0 && clientPlatforms.length >= 2) {
      for (const cp of clientPlatforms) required.add(cp);
    }
  }

  const contractPlats = [
    ...(Array.isArray(contract?.affectedPlatforms) ? contract.affectedPlatforms : []),
    ...(Array.isArray(contract?.platforms) ? contract.platforms : []),
  ];
  for (const rawP of contractPlats) {
    for (const p of detectPlatformFromText(rawP)) {
      if (realPlatforms.includes(p)) required.add(p);
    }
  }

  return [...required];
}

export function isZeroDiffVerifiedReleaseEligible(root, state, fp, profile, targetPlatforms = null) {
  if (!fp?.isGit || !fp?.digest) {
    return { eligible: false, reason: 'NO_GIT_TREE_DIGEST' };
  }
  if ((state?.codeMutatedAt || 0) > 0) {
    return { eligible: false, reason: 'CODE_MUTATED' };
  }
  const substantiveFiles = [...new Set([...(state?.mutatedFiles || []), ...(fp?.codeChangedFiles || [])])]
    .map((f) => String(f || '').replace(/\\/g, '/'))
    .filter(isSubstantiveCodePath);
  if (substantiveFiles.length > 0) {
    return { eligible: false, reason: 'SUBSTANTIVE_FILES_CHANGED' };
  }
  if (state?.baselineTreeDigest && fp.digest !== state.baselineTreeDigest) {
    return { eligible: false, reason: 'BASELINE_TREE_DRIFT' };
  }
  if ((state?.lastCandidateBuildAt || state?.lastBuildAt || 0) > 0) {
    return { eligible: false, reason: 'CANDIDATE_BUILD_DIRTY' };
  }
  if ((state?.invalidatedAt || 0) > 0) {
    return { eligible: false, reason: 'INVALIDATED_WATERMARK' };
  }
  if (readCircuitBreakerStatus(root, state).tripped) {
    return { eligible: false, reason: 'CIRCUIT_BREAKER_TRIPPED' };
  }
  if (state?.lastTestFailed || state?.lastRuntimeVerifyFailed) {
    return { eligible: false, reason: 'RECENT_VERIFY_FAILED' };
  }

  const realPlatforms = detectProjectRealPlatforms(root, profile);
  const reqPlats =
    Array.isArray(targetPlatforms) && targetPlatforms.length > 0
      ? targetPlatforms
      : computeRequiredPlatforms(root, profile, state, fp);
  const readiness = resolveProjectRobotReadiness(root, profile, reqPlats, realPlatforms);
  if (readiness.status !== 'READY' || readiness.targets.length === 0) {
    return { eligible: false, reason: 'ROBOT_NOT_READY' };
  }

  const latestPassAtByPlatform = {};
  for (const tgt of readiness.targets) {
    const proof = inspectValidRuntimeProofOnDisk(root, tgt.key, 0, fp.digest, state?.invalidatedAt || 0);
    if (!proof.ok || proof.source !== 'signed_receipt' || proof.doc?.treeDigest !== fp.digest) {
      return { eligible: false, reason: proof.reason || `MISSING_MATCHING_RECEIPT:${tgt.key}` };
    }
    const verifiedAt = Number(proof.doc?.verifiedAtMs || 0);
    const normKey = normalizeEvidencePlatformToken(tgt.platform || tgt.key) || 'runtime';
    if (verifiedAt > 0) {
      latestPassAtByPlatform[normKey] = Math.max(latestPassAtByPlatform[normKey] || 0, verifiedAt);
    }
  }

  const evFail = checkRecentEvidenceFailure(root, 0, {
    coveredPlatforms: reqPlats,
    latestPassAtByPlatform,
  });
  if (evFail) {
    return { eligible: false, reason: `RECENT_EVIDENCE_FAILURE:${evFail}` };
  }

  return { eligible: true, treeDigest: fp.digest, targets: readiness.targets.map((t) => t.key) };
}

export function classifyChangeTier(root, state, fp, profile = null) {
  const substantiveFiles = [...new Set([...(state?.mutatedFiles || []), ...(fp?.codeChangedFiles || [])])]
    .map((f) => String(f || '').replace(/\\/g, '/'))
    .filter(isSubstantiveCodePath)
    .sort();

  const hasBuild = (state?.lastCandidateBuildAt || state?.lastBuildAt || 0) > 0 || (state?.lastFormalReleaseAt || 0) > 0;
  const hasDelivery = (state?.deliveredToDesktopAt || 0) > 0;

  if (substantiveFiles.length === 0 && !hasBuild && !hasDelivery) {
    return {
      tier: 'L0_DOC_OR_READONLY',
      requiredRoles: [],
      substantiveFiles,
      changedLines: 0,
      distinctModules: [],
      touchedPlatforms: [],
      touchesCoreGovernance: false,
    };
  }

  if (substantiveFiles.length === 0 && (hasBuild || hasDelivery)) {
    const zeroDiff = isZeroDiffVerifiedReleaseEligible(root, state, fp, profile);
    if (zeroDiff.eligible) {
      return {
        tier: 'L0_ZERO_DIFF_VERIFIED_RELEASE',
        requiredRoles: [],
        substantiveFiles,
        changedLines: 0,
        distinctModules: [],
        touchedPlatforms: [],
        touchesCoreGovernance: false,
      };
    }
  }

  const changedLines = estimateChangedLines(root, substantiveFiles, fp);
  const distinctModules = [...new Set(substantiveFiles.map(extractModuleKey))];
  const touchedPlatforms = computeRequiredPlatforms(root, profile, state, fp);
  const touchesCoreGovernance = substantiveFiles.some((f) => CORE_GOVERNANCE_PATH_RE.test(f));

  if (
    distinctModules.length >= 2 ||
    touchedPlatforms.length >= 2 ||
    substantiveFiles.length >= 5 ||
    touchesCoreGovernance
  ) {
    return {
      tier: 'L4_CROSS_MODULE',
      requiredRoles: ['pstack-architect', 'pstack-comment-sicko', 'pstack-qa-monkey'],
      substantiveFiles,
      changedLines,
      distinctModules,
      touchedPlatforms,
      touchesCoreGovernance,
    };
  }

  if (substantiveFiles.length >= 2) {
    return {
      tier: 'L3_MULTI_FILE',
      requiredRoles: ['pstack-comment-sicko', 'pstack-qa-monkey'],
      substantiveFiles,
      changedLines,
      distinctModules,
      touchedPlatforms,
      touchesCoreGovernance,
    };
  }

  if (changedLines > 15 || hasBuild || hasDelivery) {
    return {
      tier: 'L2_SUBSTANTIVE_SINGLE',
      requiredRoles: ['pstack-qa-monkey'],
      substantiveFiles,
      changedLines,
      distinctModules,
      touchedPlatforms,
      touchesCoreGovernance,
    };
  }

  return {
    tier: 'L1_TINY_SINGLE',
    requiredRoles: [],
    substantiveFiles,
    changedLines,
    distinctModules,
    touchedPlatforms,
    touchesCoreGovernance,
  };
}

export function evaluateSeparationOfPowers(root, state, fp, profile = null, opts = {}) {
  const host = String(opts?.host || 'antigravity').toLowerCase();
  const enforced = SUBAGENT_CAPABLE_HOSTS.has(host);
  const tierInfo = classifyChangeTier(root, state, fp, profile);

  if (tierInfo.requiredRoles.length === 0) {
    return { ok: true, enforced, host, ...tierInfo, missingRoles: [], staleRoles: [], blockers: [], advisoryBlockers: [] };
  }

  const requiredFreshSince = getRequiredFreshSince(state);
  const invalidatedAt = state?.invalidatedAt || 0;
  const missingRoles = [];
  const staleRoles = [];
  const advisoryBlockers = [];

  for (const role of tierInfo.requiredRoles) {
    const entry = state?.subagents?.[role] || createEmptySubagentEntry();
    const lastOk = Number(entry.lastOkAt || 0);
    const lastErr = Number(entry.lastErrorAt || 0);

    if (lastOk <= 0 || lastErr > lastOk) {
      missingRoles.push(role);
      advisoryBlockers.push(
        `【缺门禁 7 · 五岗物理分权 (${tierInfo.tier})】本轮改动等级为 ${tierInfo.tier}（实质文件 ${tierInfo.substantiveFiles.length} 个 / ${tierInfo.changedLines} 行），但尚未实名派单并通过 \`${role}\`！禁止总管身兼多岗自审自验，必须先调用子智能体 \`${role}\` 完成独立审查/质检。`,
      );
      continue;
    }

    if (role === 'pstack-architect') {
      const cycleStart = Math.max(1, state?.cycleStartAt || 0);
      if (lastOk < cycleStart - 1500) {
        staleRoles.push(role);
        advisoryBlockers.push(
          `【缺门禁 7 · 架构评审已过期 (${tierInfo.tier})】\`pstack-architect\` 最近通过时间早于本轮周期起点，请先派单 \`pstack-architect\` 完成本轮跨边界方案评审。`,
        );
      }
    } else if (role === 'pstack-comment-sicko') {
      const firstMut = Math.max(1, state?.firstCodeMutatedAt || 0);
      const auditedSet = new Set(Array.isArray(entry.mutatedFilesAtAudit) ? entry.mutatedFilesAtAudit : []);
      const unauditedFiles = tierInfo.substantiveFiles.filter((f) => !auditedSet.has(f));
      if (lastOk < firstMut - 1500) {
        staleRoles.push(role);
        advisoryBlockers.push(
          `【缺门禁 7 · 注释与除草审计已过期 (${tierInfo.tier})】\`pstack-comment-sicko\` 必须在改码之后实名执行代码卫生审计。`,
        );
      } else if (unauditedFiles.length > 0) {
        staleRoles.push(role);
        advisoryBlockers.push(
          `【缺门禁 7 · 新增未审文件 (${tierInfo.tier})】\`pstack-comment-sicko\` 审计后又新增修改了未审代码文件（${unauditedFiles.slice(0, 5).join(', ')}），请重新派单 \`pstack-comment-sicko\` 补审。`,
        );
      }
    } else if (role === 'pstack-qa-monkey') {
      const staleByInvalidation = invalidatedAt > 0 && lastOk <= invalidatedAt;
      const staleByFresh = requiredFreshSince > 0 && lastOk < requiredFreshSince - 1500;
      if (staleByInvalidation || staleByFresh) {
        staleRoles.push(role);
        advisoryBlockers.push(
          `【缺门禁 7 · 质检报告已过期 (${tierInfo.tier})】最终改码/候选构建/验证中断之后尚未重新派单 \`pstack-qa-monkey\` 独立验收，请实名派单 \`pstack-qa-monkey\` 复检后再交付。`,
        );
      }
    }
  }

  const blockers = enforced ? advisoryBlockers : [];
  if (!enforced && advisoryBlockers.length > 0) {
    logGateEvent({
      event: 'separation-of-powers-advisory',
      host,
      workspaceDir: root,
      tier: tierInfo.tier,
      missingRoles,
      staleRoles,
    });
  }

  return {
    ok: blockers.length === 0,
    enforced,
    host,
    ...tierInfo,
    missingRoles,
    staleRoles,
    blockers,
    advisoryBlockers,
  };
}

function findLatestTaskContract(root) {
  const auditDir = join(root, '.audit');
  if (!existsSync(auditDir)) return null;
  let files = [];
  try {
    files = readdirSync(auditDir)
      .filter((f) => /^contract-.+\.json$/i.test(f))
      .map((f) => {
        const full = join(auditDir, f);
        return { name: f, full, mtimeMs: statSync(full).mtimeMs };
      })
      .sort((a, b) => b.mtimeMs - a.mtimeMs);
  } catch {
    return null;
  }
  for (const item of files) {
    const doc = safeJsonParse(readFileSync(item.full, 'utf8'), null);
    if (doc && typeof doc.taskId === 'string' && doc.taskId.trim()) {
      return { auditDir, contractPath: item.full, mtimeMs: item.mtimeMs, contract: doc };
    }
  }
  return null;
}

function tokenizeCommandArgs(cmdStr) {
  const text = String(cmdStr || '');
  const tokens = [];
  let cur = '';
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (quote === '"' && ch === '\\' && i + 1 < text.length && (text[i + 1] === '"' || text[i + 1] === '\\')) {
        cur += text[++i];
        continue;
      }
      if (ch === quote) {
        quote = null;
        continue;
      }
      cur += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (cur) {
        tokens.push(cur);
        cur = '';
      }
      continue;
    }
    cur += ch;
  }
  if (cur) tokens.push(cur);
  return tokens;
}

export function extractExplicitOutputPathsFromCommand(root, commandOrArgs) {
  let tokenGroups = [];
  if (Array.isArray(commandOrArgs)) {
    if (commandOrArgs.length === 1 && /\s/.test(String(commandOrArgs[0] || ''))) {
      tokenGroups = splitShellSegments(commandOrArgs[0]).map(tokenizeCommandArgs);
    } else {
      tokenGroups = [commandOrArgs.map((a) => String(a || '').replace(/^["']|["']$/g, '')).filter(Boolean)];
    }
  } else if (typeof commandOrArgs === 'string') {
    tokenGroups = splitShellSegments(commandOrArgs).map(tokenizeCommandArgs);
  }
  const base = root ? resolve(root) : process.cwd();
  const out = [];
  const seen = new Set();
  const pushPath = (rawVal) => {
    const cleaned = String(rawVal || '').trim().replace(/^["']|["']$/g, '');
    if (!cleaned || cleaned.startsWith('-')) return;
    const abs = isAbsolute(cleaned) ? resolve(cleaned) : resolve(base, cleaned);
    const key = normalizePathKey(abs);
    if (!seen.has(key)) {
      seen.add(key);
      out.push(abs);
    }
  };
  for (const tokens of tokenGroups) {
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      const eqMatch = tok.match(EXPLICIT_OUT_EQ_RE);
      if (eqMatch) {
        pushPath(eqMatch[1]);
        continue;
      }
      if (EXPLICIT_OUT_FLAG_RE.test(tok) && i + 1 < tokens.length) {
        pushPath(tokens[++i]);
      }
    }
  }
  return out;
}

function normalizeEvidencePlatformToken(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return null;
  const stripped = s.startsWith('full-accept-') ? s.slice('full-accept-'.length) : s;
  if (stripped === 'all' || stripped === 'runtime' || stripped === 'full-accept') return null;
  if (stripped === 'windows' || stripped === 'win32' || stripped === 'tauri' || stripped === 'electron' || stripped === 'desktop') {
    return 'desktop';
  }
  if (stripped === 'android' || stripped === 'mobile') return 'android';
  if (stripped === 'web' || stripped === 'browser') return 'web';
  if (stripped === 'server' || stripped === 'backend') return 'server';
  if (stripped === 'ios') return 'ios';
  return null;
}

export function detectEvidenceFilePlatforms(fileName, doc, rawHead) {
  const structuredRaw = [];
  if (typeof doc?.platform === 'string' && doc.platform.trim()) structuredRaw.push(doc.platform.trim());
  if (typeof doc?.targetPlatform === 'string' && doc.targetPlatform.trim()) structuredRaw.push(doc.targetPlatform.trim());
  if (typeof doc?.target?.platform === 'string' && doc.target.platform.trim()) structuredRaw.push(doc.target.platform.trim());
  if (Array.isArray(doc?.coveredPlatforms)) {
    for (const p of doc.coveredPlatforms) {
      if (typeof p === 'string' && p.trim()) structuredRaw.push(p.trim());
    }
  }

  if (structuredRaw.length > 0) {
    const structuredPlats = new Set();
    let hasExplicitWildcard = false;
    for (const tok of structuredRaw) {
      const lower = tok.toLowerCase();
      const stripped = lower.startsWith('full-accept-') ? lower.slice('full-accept-'.length) : lower;
      if (stripped === 'all' || stripped === 'full-accept' || stripped === 'runtime') {
        hasExplicitWildcard = true;
        continue;
      }
      const norm = normalizeEvidencePlatformToken(tok);
      if (norm) structuredPlats.add(norm);
    }
    if (structuredPlats.size > 0) return [...structuredPlats];
    if (hasExplicitWildcard) return [];
  }

  const base = basename(String(fileName || ''));
  if (base) {
    const filePlats = new Set();
    const hasMobileHint = /(?:^|[^a-z0-9])(?:android|mobile|ios)(?=$|[^a-z0-9])/i.test(base);
    if (/(?:^|[^a-z0-9])(?:android|apk|aab|mobile|autotest)(?=$|[^a-z0-9])|手机/i.test(base)) filePlats.add('android');
    if (
      /(?:^|[^a-z0-9])(?:desktop|windows|win32|electron|webview2|ui-probe)(?=$|[^a-z0-9])|\.exe\b|桌面/i.test(base) ||
      (!hasMobileHint && /(?:^|[^a-z0-9])tauri(?=$|[^a-z0-9])/i.test(base))
    ) {
      filePlats.add('desktop');
    }
    if (/(?:^|[^a-z0-9])(?:server|backend|api-test|systemd)(?=$|[^a-z0-9])/i.test(base)) filePlats.add('server');
    if (/(?:^|[^a-z0-9])(?:web|playwright|cypress|browser)(?=$|[^a-z0-9])/i.test(base)) filePlats.add('web');
    if (/(?:^|[^a-z0-9])(?:ios|iphone|ipad|simulator)(?=$|[^a-z0-9])/i.test(base)) filePlats.add('ios');
    if (filePlats.size > 0) return [...filePlats];
  }

  const cleaned = String(rawHead || '')
    .slice(0, 2000)
    .replace(/https?:\/\/tauri\.localhost(?::\d+)?[^\s"'`<>)}\]]*/gi, '');
  const bodyPlats = new Set();
  const hasAndroidBody = /(?<![a-z0-9_])(?:android|apk|aab|adb|gradle|mobile|autotest)(?![a-z0-9_])|手机/i.test(cleaned);
  if (hasAndroidBody) bodyPlats.add('android');
  const hasStrongDesktopBody =
    /(?<![a-z0-9_])(?:desktop|windows|win32|electron|webview2|ui-probe|src-tauri)(?![a-z0-9_])|\.exe\b|桌面/i.test(cleaned);
  const hasTauriBody = /(?<![a-z0-9_])tauri(?![a-z0-9_])/i.test(cleaned);
  if (hasStrongDesktopBody || (hasTauriBody && !hasAndroidBody)) {
    bodyPlats.add('desktop');
  }
  if (/(?<![a-z0-9_])(?:web|playwright|cypress|browser)(?![a-z0-9_])|(?<![a-z0-9_])localhost:\d+/i.test(cleaned)) {
    bodyPlats.add('web');
  }
  if (/(?<![a-z0-9_])(?:server|backend|api-test|systemd)(?![a-z0-9_])/i.test(cleaned)) {
    bodyPlats.add('server');
  }
  if (/(?<![a-z0-9_])(?:ios|iphone|ipad|xcrun|xcodebuild|simulator)(?![a-z0-9_])/i.test(cleaned)) {
    bodyPlats.add('ios');
  }
  return [...bodyPlats];
}

function inspectEvidenceDocFailure(doc, displayName) {
  if (!doc || typeof doc !== 'object') return null;
  if (doc.exitCode !== undefined && Number(doc.exitCode) !== 0) {
    return `证据文件 ${displayName} 记录 exitCode=${doc.exitCode}`;
  }
  if (doc.ok === false || doc.passed === false) {
    return `证据文件 ${displayName} 记录失败状态`;
  }
  if (typeof doc.failed === 'number' && doc.failed > 0) {
    return `证据文件 ${displayName} 记录 failed=${doc.failed}`;
  }
  return null;
}

export function checkRecentEvidenceFailure(root, sinceMs, opts = {}) {
  const explicitPaths = Array.isArray(opts?.explicitOutputPaths) ? opts.explicitOutputPaths.filter(Boolean) : [];
  if (explicitPaths.length > 0) {
    for (const p of explicitPaths) {
      if (!existsSync(p)) continue;
      let raw = '';
      try {
        const st = statSync(p);
        if (!st.isFile() || st.size >= 2 * 1024 * 1024) continue;
        raw = readFileSync(p, 'utf8');
      } catch {
        continue;
      }
      const doc = safeJsonParse(raw, null);
      const failure = inspectEvidenceDocFailure(doc, basename(p));
      if (failure) return failure;
    }
    return null;
  }

  const evDir = join(root, '.audit', 'evidence');
  if (!existsSync(evDir)) return null;
  let names = [];
  try {
    names = readdirSync(evDir).filter((f) => f.endsWith('.json'));
  } catch {
    return null;
  }

  const targetPlatforms = new Set();
  if (Array.isArray(opts?.coveredPlatforms)) {
    for (const p of opts.coveredPlatforms) {
      const norm = normalizeEvidencePlatformToken(p);
      if (norm) targetPlatforms.add(norm);
    }
  }
  if (opts?.platform) {
    const norm = normalizeEvidencePlatformToken(opts.platform);
    if (norm) targetPlatforms.add(norm);
  }

  const latestPassMap = {};
  if (opts?.latestPassAtByPlatform && typeof opts.latestPassAtByPlatform === 'object') {
    for (const [k, v] of Object.entries(opts.latestPassAtByPlatform)) {
      const ts = Number(v || 0);
      if (ts <= 0) continue;
      const norm = normalizeEvidencePlatformToken(k);
      const mapKey = norm || (String(k).toLowerCase() === 'runtime' ? 'runtime' : null);
      if (mapKey) latestPassMap[mapKey] = Math.max(latestPassMap[mapKey] || 0, ts);
    }
  }

  const entries = [];
  for (const f of names) {
    const full = join(evDir, f);
    try {
      const st = statSync(full);
      if (st.mtimeMs >= sinceMs - 2000 && st.size < 512 * 1024) {
        entries.push({ name: f, full, mtimeMs: st.mtimeMs, size: st.size });
      }
    } catch {}
  }
  entries.sort((a, b) => b.mtimeMs - a.mtimeMs);
  for (const item of entries.slice(0, 16)) {
    let raw = '';
    try {
      raw = readFileSync(item.full, 'utf8');
    } catch {
      continue;
    }
    const doc = safeJsonParse(raw, null);
    if (!doc || typeof doc !== 'object') continue;

    const evPlats = detectEvidenceFilePlatforms(item.name, doc, raw);
    if (targetPlatforms.size > 0 && evPlats.length > 0 && !evPlats.some((p) => targetPlatforms.has(p))) {
      continue;
    }

    if (Object.keys(latestPassMap).length > 0) {
      if (evPlats.length > 0 && evPlats.every((p) => Number(latestPassMap[p] || 0) > item.mtimeMs)) {
        continue;
      }
      if (evPlats.length === 0 && targetPlatforms.size > 0 && [...targetPlatforms].every((p) => Number(latestPassMap[p] || 0) > item.mtimeMs)) {
        continue;
      }
      if (evPlats.length === 0 && targetPlatforms.size === 0 && Number(latestPassMap.runtime || 0) > item.mtimeMs) {
        continue;
      }
    }

    const failure = inspectEvidenceDocFailure(doc, item.name);
    if (failure) return failure;
  }
  return null;
}

function collectLatestPassAtByPlatform(root, sinceMs, currentTreeDigest, invalidatedAt = 0) {
  const passMap = {};
  const auditDir = join(root, '.audit');
  if (!existsSync(auditDir)) return passMap;
  let names = [];
  try {
    names = readdirSync(auditDir).filter((f) => /^runtime-verify-.+\.json$/i.test(f));
  } catch {
    return passMap;
  }
  for (const name of names) {
    const rp = join(auditDir, name);
    let doc = null;
    try {
      doc = safeJsonParse(readFileSync(rp, 'utf8'), null);
    } catch {
      continue;
    }
    if (!doc || !verifyReceiptSignature(doc)) continue;
    if (doc.ok !== true || Number(doc.exitCode) !== 0) continue;
    if (!classifyVerifyCommand(doc.command || '', [], root, null).ok) continue;
    const verifiedAt = Number(doc.verifiedAtMs || 0);
    if (verifiedAt <= 0 || verifiedAt > Date.now() + MAX_FUTURE_CLOCK_SKEW_MS) continue;
    if (invalidatedAt > 0 && verifiedAt <= invalidatedAt) continue;
    if (sinceMs > 0 && verifiedAt < sinceMs - 1500) continue;
    if (currentTreeDigest && doc.treeDigest && doc.treeDigest !== currentTreeDigest) continue;
    if (doc.artifactPath && doc.artifactSha256 && existsSync(doc.artifactPath)) {
      const actualSha = sha256File(doc.artifactPath);
      if (actualSha && actualSha !== doc.artifactSha256) continue;
    }
    const platTokens = [
      doc.platform,
      ...(Array.isArray(doc.coveredPlatforms) ? doc.coveredPlatforms : []),
    ];
    let recordedSpecific = false;
    for (const p of platTokens) {
      const norm = normalizeEvidencePlatformToken(p);
      if (norm) {
        passMap[norm] = Math.max(passMap[norm] || 0, verifiedAt);
        recordedSpecific = true;
      }
    }
    if (!recordedSpecific) {
      passMap.runtime = Math.max(passMap.runtime || 0, verifiedAt);
    }
  }
  return passMap;
}

function receiptCoversPlatform(doc, requestedPlatform) {
  if (requestedPlatform === 'full-accept') return doc.scope === 'full-accept';
  if (requestedPlatform.startsWith('full-accept-')) {
    const targetPlat = requestedPlatform.slice('full-accept-'.length);
    if (doc.scope !== 'full-accept') return false;
    if (doc.platform === requestedPlatform || doc.platform === targetPlat) return true;
    return Array.isArray(doc.coveredPlatforms) && doc.coveredPlatforms.includes(targetPlat);
  }
  if (requestedPlatform === 'runtime') return true;
  if (doc.platform === requestedPlatform) return true;
  if (Array.isArray(doc.coveredPlatforms)) {
    return doc.coveredPlatforms.includes(requestedPlatform);
  }
  return false;
}

function hasStructuredEvidenceMetrics(doc) {
  if (verifyReceiptSignature(doc)) return true;
  if (doc.exitCode !== 0) return false;
  if (typeof doc.durationMs === 'number' && doc.durationMs >= 0) return true;
  if (typeof doc.passed === 'number' && doc.passed > 0) return true;
  if (typeof doc.total === 'number' && doc.total > 0) return true;
  if (Array.isArray(doc.checks) && doc.checks.length > 0) return true;
  if (Array.isArray(doc.scenarios) && doc.scenarios.length > 0) return true;
  if (Array.isArray(doc.steps) && doc.steps.length > 0) return true;
  return false;
}

export function inspectValidRuntimeProofOnDisk(root, platform, sinceMs, currentTreeDigest, invalidatedAt = 0) {
  const auditDir = join(root, '.audit');
  if (!existsSync(auditDir)) return { ok: false, reason: 'NO_AUDIT_DIR' };

  const profile = loadStudioProjectProfile(root);
  const projectGuiPlatforms = detectProjectGuiPlatformsLite(root, profile);
  const isServerRequest = platform === 'server' || platform === 'full-accept-server';
  const isExplicitGuiPlatformRequest =
    platform === 'android' ||
    platform === 'full-accept-android' ||
    platform === 'ios' ||
    platform === 'full-accept-ios' ||
    platform === 'web' ||
    platform === 'full-accept-web';
  const isDesktopGuiRequest =
    (platform === 'desktop' || platform === 'full-accept-desktop') &&
    projectGuiPlatforms.includes('desktop');
  const isGeneralGuiRequest =
    (platform === 'full-accept' || platform === 'runtime') &&
    projectGuiPlatforms.length > 0;
  const isPlatformGuiRequest =
    !isServerRequest && (isExplicitGuiPlatformRequest || isDesktopGuiRequest || isGeneralGuiRequest);

  const receiptCandidates = [];
  if (platform === 'full-accept') {
    receiptCandidates.push(join(auditDir, 'runtime-verify-full-accept.json'));
  } else if (platform.startsWith('full-accept-')) {
    receiptCandidates.push(join(auditDir, `runtime-verify-${platform}.json`));
    receiptCandidates.push(join(auditDir, 'runtime-verify-full-accept.json'));
  } else {
    receiptCandidates.push(join(auditDir, `runtime-verify-${platform}.json`));
    receiptCandidates.push(join(auditDir, `runtime-verify-full-accept-${platform}.json`));
    receiptCandidates.push(join(auditDir, 'runtime-verify-full-accept.json'));
    if (platform === 'runtime') {
      for (const p of ['desktop', 'android', 'web', 'server']) {
        receiptCandidates.push(
          join(auditDir, `runtime-verify-full-accept-${p}.json`),
          join(auditDir, `runtime-verify-${p}.json`),
        );
      }
    }
  }

  const loadedCandidates = [];
  for (const rp of [...new Set(receiptCandidates)]) {
    if (!existsSync(rp)) continue;
    const doc = safeJsonParse(readFileSync(rp, 'utf8'), null);
    if (!doc) continue;
    if (!verifyReceiptSignature(doc)) {
      return { ok: false, reason: `SIGNATURE_INVALID:${basename(rp)}（疑似手改伪造回执）` };
    }
    loadedCandidates.push({ rp, doc, verifiedAt: Number(doc.verifiedAtMs || 0) });
  }
  loadedCandidates.sort((a, b) => b.verifiedAt - a.verifiedAt);

  let lastRejectReason = null;
  for (const { rp, doc, verifiedAt } of loadedCandidates) {
    if (!receiptCoversPlatform(doc, platform)) {
      lastRejectReason = `PLATFORM_NOT_COVERED:${basename(rp)} 未覆盖 ${platform}`;
      continue;
    }
    if (doc.ok !== true || Number(doc.exitCode) !== 0) {
      return { ok: false, reason: `RECEIPT_FAILED:${basename(rp)}` };
    }
    if (verifiedAt > Date.now() + MAX_FUTURE_CLOCK_SKEW_MS) {
      return { ok: false, reason: `RECEIPT_FUTURE_TIMESTAMP:${basename(rp)} 时间戳异常超前当前时间` };
    }
    const cmdCls = classifyVerifyCommand(doc.command || '', [], root, profile);
    if (!cmdCls.ok) {
      return { ok: false, reason: `INVALID_UNIT_TEST_COMMAND:${basename(rp)} (${cmdCls.code})` };
    }
    if (
      Number(doc.schema || 0) < 4 ||
      doc.qaAudit?.ok !== true ||
      Number(doc.qaAudit?.violationCount ?? -1) !== 0 ||
      Number(doc.qaAudit?.reportCount || 0) <= 0 ||
      !Array.isArray(doc.qaReportPaths) ||
      doc.qaReportPaths.length === 0
    ) {
      return {
        ok: false,
        reason: `RECEIPT_UNAUDITED_OR_LEGACY:${basename(rp)} 缺少 schema>=4 与 0 违规结构化 QA 报告审计结果`,
      };
    }
    const isGuiProofRequired =
      doc.surfaceKind === 'gui' ||
      doc.surfaceKind === 'mixed' ||
      isPlatformGuiRequest;
    if (isGuiProofRequired) {
      if (Number(doc.schema || 0) < 5) {
        return {
          ok: false,
          reason: `GUI_RECEIPT_LEGACY_SCHEMA_FORBIDDEN:${basename(rp)}（v1.8.0 起 GUI 端拒收旧版 schema<5 盲测回执，请重跑带真屏截图与零乱码审计的 --run-verified）`,
        };
      }
      if (
        doc.visualEvidence?.required !== true ||
        doc.visualEvidence?.ok !== true ||
        !Array.isArray(doc.visualEvidence?.images) ||
        doc.visualEvidence.images.length < 1
      ) {
        return {
          ok: false,
          reason: `GUI_VISUAL_EVIDENCE_MISSING:${basename(rp)} 缺少有效通过态真屏截图证据`,
        };
      }
      for (const img of doc.visualEvidence.images) {
        const rawImgPath = String(img?.absPath || img?.path || '').trim();
        const expectedImgSha = typeof img?.sha256 === 'string' ? img.sha256.trim().toLowerCase() : '';
        const absImg = rawImgPath
          ? isAbsolute(rawImgPath)
            ? resolve(rawImgPath)
            : resolve(root, rawImgPath)
          : '';
        if (!absImg || !existsSync(absImg) || !/^[0-9a-f]{64}$/.test(expectedImgSha)) {
          return {
            ok: false,
            reason: `GUI_SCREENSHOT_MISSING_OR_TAMPERED:${basename(absImg || 'unknown')} 通过态截图缺失或缺少有效哈希`,
          };
        }
        const actualImgSha = sha256File(absImg);
        if (!actualImgSha || actualImgSha.toLowerCase() !== expectedImgSha) {
          return {
            ok: false,
            reason: `GUI_SCREENSHOT_MISSING_OR_TAMPERED:${basename(absImg)} 截图文件已被篡改，与签发时哈希不一致`,
          };
        }
      }
      if (
        doc.contentIntegrity?.required !== true ||
        doc.contentIntegrity?.ok !== true ||
        Number(doc.contentIntegrity?.garbledCount ?? 1) !== 0
      ) {
        return {
          ok: false,
          reason: `GUI_CONTENT_INTEGRITY_MISSING:${basename(rp)} 缺少零乱码可见文本内容完整性审计证据`,
        };
      }
    }
    const shaMap = doc.qaReportSha256s && typeof doc.qaReportSha256s === 'object' ? doc.qaReportSha256s : null;
    if (!shaMap || Object.keys(shaMap).length === 0) {
      return {
        ok: false,
        reason: `QA_REPORT_SHA_MISSING:${basename(rp)} 缺少 QA 报告哈希锁定字段`,
      };
    }
    for (const rawReportPath of doc.qaReportPaths) {
      const absReport = isAbsolute(rawReportPath) ? resolve(rawReportPath) : resolve(root, rawReportPath);
      const relKey = normalizeRelPosix(relative(root, absReport));
      const expectedSha = shaMap[relKey] || shaMap[rawReportPath] || shaMap[absReport];
      if (!expectedSha || !existsSync(absReport)) {
        return {
          ok: false,
          reason: `QA_REPORT_MISSING:${basename(absReport)} 已缺失或未登记哈希`,
        };
      }
      const actualReportSha = sha256File(absReport);
      if (!actualReportSha || actualReportSha !== expectedSha) {
        return {
          ok: false,
          reason: `QA_REPORT_SHA_MISMATCH:${basename(absReport)} 内容已被篡改，与签发时哈希不一致`,
        };
      }
    }
    const coversAndroid =
      platform === 'android' ||
      platform === 'full-accept-android' ||
      (Array.isArray(doc.coveredPlatforms) && doc.coveredPlatforms.includes('android'));
    if (coversAndroid && doc.androidRuntimeEvidenceOk !== true) {
      return {
        ok: false,
        reason: `ANDROID_RUNTIME_EVIDENCE_MISSING:${basename(rp)} 缺少真实 Android 设备运行证据`,
      };
    }
    if (invalidatedAt > 0 && verifiedAt <= invalidatedAt) {
      return { ok: false, reason: `RECEIPT_INVALIDATED_BY_ABORT:${basename(rp)} 已被验证强杀/中断水印作废` };
    }
    if (sinceMs > 0 && verifiedAt < sinceMs - 1500) {
      lastRejectReason = `RECEIPT_STALE:${basename(rp)} 早于最新改码或构建`;
      continue;
    }
    if (currentTreeDigest && doc.treeDigest && doc.treeDigest !== currentTreeDigest) {
      return { ok: false, reason: `RECEIPT_TREE_DRIFT:${basename(rp)} 源码在真机验证后又发生了改动` };
    }
    if (doc.artifactPath && doc.artifactSha256 && existsSync(doc.artifactPath)) {
      const actualSha = sha256File(doc.artifactPath);
      if (actualSha && actualSha !== doc.artifactSha256) {
        return { ok: false, reason: `ARTIFACT_SHA_DRIFT:${basename(doc.artifactPath)} 与实测产物不一致` };
      }
    }
    return { ok: true, source: 'signed_receipt', path: rp, doc };
  }

  if (platform === 'full-accept' || platform.startsWith('full-accept-')) {
    return { ok: false, reason: lastRejectReason || `NO_FRESH_FULL_ACCEPT_ROBOT_PROOF:${platform}` };
  }

  if (isPlatformGuiRequest) {
    return { ok: false, reason: lastRejectReason || `NO_FRESH_RUNTIME_PROOF:${platform}:GUI_SIGNED_RECEIPT_REQUIRED` };
  }

  const evDir = join(auditDir, 'evidence');
  if (existsSync(evDir)) {
    let names = [];
    try {
      names = readdirSync(evDir).filter((f) => f.endsWith('.json'));
    } catch {}
    const files = [];
    for (const f of names) {
      const full = join(evDir, f);
      try {
        const st = statSync(full);
        if (
          st.mtimeMs >= sinceMs - 1500 &&
          st.mtimeMs <= Date.now() + MAX_FUTURE_CLOCK_SKEW_MS &&
          (invalidatedAt <= 0 || st.mtimeMs > invalidatedAt) &&
          st.size < 512 * 1024
        ) {
          files.push({ name: f, full, mtimeMs: st.mtimeMs, size: st.size });
        }
      } catch {}
    }
    files.sort((a, b) => b.mtimeMs - a.mtimeMs);

    for (const item of files.slice(0, 12)) {
      if (AD_HOC_LOCAL_PROBE_RE.test(item.name) || /\bprobe-/i.test(item.name)) continue;
      let raw = '';
      try {
        raw = readFileSync(item.full, 'utf8');
      } catch {
        continue;
      }
      const doc = safeJsonParse(raw, null);
      if (!doc || typeof doc !== 'object') continue;
      if (doc.adHoc === true || doc.partial === true) continue;

      const rawJson = JSON.stringify(doc).slice(0, 4000);
      if (AD_HOC_LOCAL_PROBE_RE.test(rawJson) || /["'](?:\.audit[\\/])?probe-/i.test(rawJson)) continue;

      const explicitFail =
        (doc.exitCode !== undefined && Number(doc.exitCode) !== 0) ||
        doc.ok === false ||
        doc.passed === false ||
        (typeof doc.failed === 'number' && doc.failed > 0);
      if (explicitFail) continue;

      if (!hasStructuredEvidenceMetrics(doc)) continue;

      const detectedPlats = detectEvidenceFilePlatforms(item.name, doc, rawJson);
      if (platform === 'runtime' || detectedPlats.length === 0 || detectedPlats.includes(platform)) {
        return { ok: true, source: 'evidence_json', path: item.full, doc };
      }
    }
  }

  return { ok: false, reason: lastRejectReason || `NO_FRESH_RUNTIME_PROOF:${platform}` };
}

function matchesProjectVerifyCommand(cmd, profile) {
  if (WEAK_NON_VERIFY_RE.test(cmd)) return false;
  if (RUNTIME_VERIFY_CMD_RE.test(cmd)) return true;
  if (!profile) return false;
  const skillName = String(profile?.verifySkill?.name || '').trim();
  if (skillName && cmd.toLowerCase().includes(skillName.toLowerCase())) return true;
  const verifyCmds = Array.isArray(profile?.commands?.verify) ? profile.commands.verify : [];
  for (const vc of verifyCmds) {
    const s = String(vc || '').trim();
    if (!s || /\b(?:lint|typecheck|doctor)\b/i.test(s)) continue;
    if (cmd.includes(s)) return true;
  }
  const robotCmds = collectRobotConfigEntries(profile).map((e) => e.cmd);
  if (robotCmds.length > 0 && commandMatchesSuiteList(cmd, robotCmds)) return true;
  return false;
}

function requiresRuntimeVerify(root, profile, state, requiredPlats = []) {
  if ((state.deliveredToDesktopAt || 0) > 0) return true;
  if (requiredPlats.length > 0) return true;
  if ((state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 && (state.builtPlatforms || []).some((p) => p === 'desktop' || p === 'android')) {
    return true;
  }
  const realPlats = detectProjectRealPlatforms(root, profile);
  if (realPlats.some((p) => p === 'desktop' || p === 'android') && (state.codeMutatedAt || 0) > 0) {
    return true;
  }
  if (collectRobotConfigEntries(profile).length > 0) return true;
  const fullAcceptCmds = [
    ...(Array.isArray(profile?.commands?.fullAccept) ? profile.commands.fullAccept : []),
    ...(Array.isArray(profile?.commands?.accept) ? profile.commands.accept : []),
  ].filter((c) => String(c || '').trim().length > 0);
  const byPlatCfg = profile?.commands?.fullAcceptByPlatform;
  const hasFullAcceptByPlat = Boolean(
    byPlatCfg &&
    typeof byPlatCfg === 'object' &&
    Object.values(byPlatCfg).some(
      (arr) => Array.isArray(arr) && arr.some((c) => String(c || '').trim().length > 0),
    ),
  );
  if (fullAcceptCmds.length > 0 || hasFullAcceptByPlat) return true;
  const scriptsDir = join(root, 'scripts');
  if (existsSync(scriptsDir)) {
    try {
      if (readdirSync(scriptsDir).some((f) => SCRIPTS_ROBOT_FILE_RE.test(f))) return true;
    } catch {}
  }
  if (profile?.verifySkill?.name) {
    const verifyCmds = Array.isArray(profile?.commands?.verify) ? profile.commands.verify : [];
    const hasUiVerify = verifyCmds.some((c) => /(?:ui|e2e|probe|real|smoke|android|desktop)/i.test(String(c)));
    if (hasUiVerify && realPlats.length > 0) return true;
  }
  return false;
}

function parseTimestampMs(val) {
  if (typeof val === 'number' && Number.isFinite(val) && val > 0) return val;
  if (typeof val === 'string' && val.trim()) {
    const asNum = Number(val);
    if (Number.isFinite(asNum) && asNum > 0) return asNum;
    const parsed = Date.parse(val);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  return 0;
}

export function readCircuitBreakerStatus(workspaceDir, state = null) {
  const stateCb = state?.circuitBreaker && typeof state.circuitBreaker === 'object' ? state.circuitBreaker : null;
  const stateTripped = stateCb?.tripped === true;
  const stateTrippedAtMs = parseTimestampMs(stateCb?.trippedAtMs || stateCb?.trippedAt);
  const stateHasV2Fields =
    Array.isArray(stateCb?.requiredPlatforms) &&
    (stateCb.requiredPlatforms.length > 0 ||
      (Array.isArray(stateCb?.failedPlatforms) && stateCb.failedPlatforms.length > 0) ||
      (Array.isArray(stateCb?.passedPlatforms) && stateCb.passedPlatforms.length > 0) ||
      (Array.isArray(stateCb?.pendingPlatforms) && stateCb.pendingPlatforms.length > 0));

  const baseStatus = {
    tripped: stateTripped,
    corrupt: false,
    corruptReason: null,
    schema: stateTripped ? (stateHasV2Fields ? 2 : 1) : 0,
    trippedAtMs: stateTripped ? stateTrippedAtMs : 0,
    requiredPlatforms: Array.isArray(stateCb?.requiredPlatforms) ? [...stateCb.requiredPlatforms] : [],
    failedPlatforms: Array.isArray(stateCb?.failedPlatforms) ? [...stateCb.failedPlatforms] : [],
    passedPlatforms: Array.isArray(stateCb?.passedPlatforms) ? [...stateCb.passedPlatforms] : [],
    pendingPlatforms: Array.isArray(stateCb?.pendingPlatforms) ? [...stateCb.pendingPlatforms] : [],
    blockingReasons: Array.isArray(stateCb?.blockingReasons) ? [...stateCb.blockingReasons] : [],
    unresolvedBlockers: Array.isArray(stateCb?.unresolvedBlockers) ? [...stateCb.unresolvedBlockers] : [],
  };

  if (!workspaceDir) return baseStatus;
  const auditDir = join(workspaceDir, '.audit');
  let auditLst;
  try {
    auditLst = lstatSync(auditDir);
  } catch (err) {
    if (err && err.code === 'ENOENT') return baseStatus;
    return { ...baseStatus, tripped: true, corrupt: true, corruptReason: 'STAT_FAILED', schema: 0 };
  }
  if (auditLst.isSymbolicLink() || !auditLst.isDirectory()) {
    return { ...baseStatus, tripped: true, corrupt: true, corruptReason: 'SYMLINK_OR_NON_FILE', schema: 0 };
  }

  const cbPath = join(auditDir, 'gate-circuit-breaker.json');
  let lst;
  try {
    lst = lstatSync(cbPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return baseStatus;
    return { ...baseStatus, tripped: true, corrupt: true, corruptReason: 'STAT_FAILED', schema: 0 };
  }
  if (lst.isSymbolicLink() || !lst.isFile()) {
    return { ...baseStatus, tripped: true, corrupt: true, corruptReason: 'SYMLINK_OR_NON_FILE', schema: 0 };
  }
  let doc = null;
  try {
    doc = safeJsonParse(readFileSync(cbPath, 'utf8'), null);
  } catch {
    return { ...baseStatus, tripped: true, corrupt: true, corruptReason: 'READ_FAILED', schema: 0 };
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return { ...baseStatus, tripped: true, corrupt: true, corruptReason: 'INVALID_JSON', schema: 0 };
  }
  const docSchema = Number(doc.schema || 0);
  if (docSchema >= 2 && (typeof doc.integritySig !== 'string' || !doc.integritySig)) {
    return { ...baseStatus, tripped: true, corrupt: true, corruptReason: 'SIGNATURE_MISSING', schema: 0 };
  }
  if (doc.integritySig !== undefined && !verifyReceiptSignature(doc)) {
    return { ...baseStatus, tripped: true, corrupt: true, corruptReason: 'SIGNATURE_INVALID', schema: 0 };
  }
  if (doc.tripped !== true) {
    return { ...baseStatus, tripped: true, corrupt: true, corruptReason: 'INVALID_TRIPPED_STATE', schema: 0 };
  }
  const diskTrippedAtMs =
    parseTimestampMs(doc.trippedAtMs) ||
    parseTimestampMs(doc.trippedAt) ||
    Math.floor(lst.mtimeMs || 0);
  return {
    tripped: true,
    corrupt: false,
    corruptReason: null,
    schema: docSchema >= 2 ? 2 : 1,
    trippedAtMs: Math.max(diskTrippedAtMs, stateTripped ? stateTrippedAtMs : 0),
    requiredPlatforms: Array.isArray(doc.requiredPlatforms) ? [...doc.requiredPlatforms] : baseStatus.requiredPlatforms,
    failedPlatforms: Array.isArray(doc.failedPlatforms) ? [...doc.failedPlatforms] : baseStatus.failedPlatforms,
    passedPlatforms: Array.isArray(doc.passedPlatforms) ? [...doc.passedPlatforms] : baseStatus.passedPlatforms,
    pendingPlatforms: Array.isArray(doc.pendingPlatforms) ? [...doc.pendingPlatforms] : baseStatus.pendingPlatforms,
    blockingReasons: Array.isArray(doc.blockingReasons) ? [...doc.blockingReasons] : baseStatus.blockingReasons,
    unresolvedBlockers: Array.isArray(doc.unresolvedBlockers) ? [...doc.unresolvedBlockers] : baseStatus.unresolvedBlockers,
  };
}

function isCircuitBreakerTripped(workspaceDir, state) {
  return readCircuitBreakerStatus(workspaceDir, state).tripped;
}

function isPostTripAuditedReceipt(proof, trippedAtMs = 0) {
  return (
    proof?.ok === true &&
    proof.source === 'signed_receipt' &&
    Number(proof.doc?.schema || 0) >= 4 &&
    proof.doc?.qaAudit?.ok === true &&
    Number(proof.doc?.qaAudit?.violationCount ?? -1) === 0 &&
    Number(proof.doc?.verifiedAtMs || 0) > (trippedAtMs || 0)
  );
}

export function evaluateCircuitBreakerServerBypass({
  workspaceDir,
  cmd,
  buildCls,
  profile,
  state,
  fp,
  cbStatus,
  realPlatforms,
  requiredFreshSince,
}) {
  if (!cbStatus || cbStatus.corrupt) {
    return {
      allowed: false,
      code: 'CIRCUIT_BREAKER_CORRUPT',
      reason: `熔断文件损坏或签名篡改 (${cbStatus?.corruptReason || 'CORRUPT'})，禁止任何分层放行，请先排查并通过全绿 Stop 终审恢复`,
    };
  }
  if (buildCls?.scopedSinglePlatform !== 'server') {
    return {
      allowed: false,
      code: 'NOT_SCOPED_SINGLE_SERVER_RELEASE',
      reason: '仅纯单端 server 部署脚本允许在熔断期申请分层放行（多端/复合/未限定端发版一律拦截）',
    };
  }
  if (
    isDesktopDeliveryCommand(cmd) ||
    isLiveInstallOrDeployCommand(cmd, workspaceDir).hit ||
    isCircuitBreakerBlockedGitOrGh(cmd).blocked
  ) {
    return {
      allowed: false,
      code: 'CROSS_PLATFORM_SIDE_EFFECT_BLOCKED',
      reason: '命令包含跨端投放、本机装机或远端发布副作用，熔断期严禁放行',
    };
  }
  const actualReal = Array.isArray(realPlatforms) ? realPlatforms : detectProjectRealPlatforms(workspaceDir, profile);
  const readiness = resolveProjectRobotReadiness(workspaceDir, profile, ['server'], actualReal);
  if (readiness.status !== 'READY' || readiness.targets.length === 0) {
    return {
      allowed: false,
      code: 'MISSING_FULL_ACCEPT_ROBOT',
      reason: readiness.reason || '缺少有效的 server 端全功能检测机器人',
    };
  }

  const hasDedicatedServerRobot = (readiness.suiteInfo?.byPlatform?.server || []).length > 0;
  const invalidatedAt = state?.invalidatedAt || 0;
  const latestPassAtByPlatform = {};
  let bestProof = null;

  for (const tgt of readiness.targets) {
    const tgtFreshSince = state ? getRequiredFreshSince(state, tgt.platform || tgt.key) : requiredFreshSince;
    const proof = inspectValidRuntimeProofOnDisk(workspaceDir, tgt.key, tgtFreshSince, fp?.digest || null, invalidatedAt);
    const verifiedAtMs = Number(proof.doc?.verifiedAtMs || 0);
    const validForBypass = isPostTripAuditedReceipt(proof, cbStatus.trippedAtMs);

    if (!validForBypass) {
      const stalePreTrip = proof.ok && verifiedAtMs <= (cbStatus.trippedAtMs || 0);
      const splitHint =
        !hasDedicatedServerRobot && tgt.key === 'full-accept'
          ? '；请为 server 端拆分登记 commands.robot.server 并单端跑通以解除跨端死锁'
          : '';
      const detail = stalePreTrip
        ? `仅检测到熔断前旧回执 (verifiedAtMs=${verifiedAtMs} <= trippedAtMs=${cbStatus.trippedAtMs})`
        : proof.reason || '未满足 schema:5 / audit-qa-report 0 违规 / 熔断后新鲜回执要求';
      const platArg = tgt.platform ? ` --platform ${tgt.platform}` : '';
      return {
        allowed: false,
        code: stalePreTrip ? 'SERVER_RECEIPT_PRE_TRIP_STALE' : 'SERVER_RECEIPT_NOT_READY',
        reason: `server 分层放行被拒：${detail}${splitHint}（请先在熔断后运行 --run-verified --scope full-accept${platArg} --project "${workspaceDir}" -- ${tgt.suites[0]}）`,
      };
    }

    latestPassAtByPlatform.server = Math.max(latestPassAtByPlatform.server || 0, verifiedAtMs);
    if (!bestProof || verifiedAtMs > bestProof.verifiedAtMs) {
      bestProof = { receiptPath: proof.path, verifiedAtMs, targetKey: tgt.key };
    }
  }

  const serverEvFail = checkRecentEvidenceFailure(workspaceDir, Math.max(0, requiredFreshSince - 5000), {
    coveredPlatforms: ['server'],
    latestPassAtByPlatform,
  });
  if (serverEvFail) {
    return {
      allowed: false,
      code: 'SERVER_RECENT_EVIDENCE_FAILURE',
      reason: `检测到 server 端在最近通过回执之后出现新的失败证据（${serverEvFail}），禁止分层放行`,
    };
  }

  return {
    allowed: true,
    receiptPath: bestProof.receiptPath,
    verifiedAtMs: bestProof.verifiedAtMs,
    targetKey: bestProof.targetKey,
  };
}

function isProtectedWritePath(absOrRelPath, workspaceDir) {
  const norm = String(absOrRelPath || '').replace(/\\/g, '/');
  if (PROTECTED_GATE_FILE_RE.test(norm)) {
    return {
      blocked: true,
      reason: `【大师工坊防篡改拦截】禁止 AI 直接编辑或伪造门禁证据/状态文件 (${basename(norm)})！必须通过正规 \`studio-engine.mjs\` 或 \`studio-delivery-gate-hook.mjs --run-verified\` 真实跑通生成。`,
    };
  }
  if (GLOBAL_HOOK_CONFIG_RE.test(norm)) {
    const isHostCopyOrConfig = /(?:^|\/)(?:\.claude|\.cursor)\/(?:settings\.json|hooks\.json|tools\/studio-[^/]+\.mjs)$/i.test(norm);
    const isInsideWorkspace =
      workspaceDir &&
      normalizePathKey(absOrRelPath).startsWith(normalizePathKey(workspaceDir) + '/');
    if (isHostCopyOrConfig || !isInsideWorkspace) {
      return {
        blocked: true,
        reason: `【大师工坊自保护拦截】禁止直接修改全局监管钩子配置或门禁脚本 (${basename(norm)})！请使用正规安装/更新脚本维护，严禁自行关闭监管。`,
      };
    }
  }
  return { blocked: false };
}

function extractFileExtensionsFromPaths(text) {
  const exts = [];
  const raw = String(text || '');
  const candidates = [];

  for (const m of raw.matchAll(/"([^"\r\n]+)"|'([^'\r\n]+)'/g)) {
    candidates.push(m[1] ?? m[2] ?? '');
  }
  for (const seg of unwrapSubshellCommands(raw)) {
    const head = extractSegmentHead(seg);
    for (const tok of tokenizeCommandArgs(head.argsRest)) {
      if (!tok || tok.startsWith('-')) continue;
      candidates.push(tok);
    }
  }

  for (const cand of candidates) {
    const cleaned = String(cand || '').trim().replace(/^[(]+|[),;]+$/g, '');
    if (!cleaned || cleaned.startsWith('[') || cleaned.includes('::') || cleaned.startsWith('$')) continue;
    const base = basename(cleaned);
    if (!base || /^v?\d+(?:\.\d+)+$/i.test(base)) continue;
    const extMatch = base.match(/(\.[a-z][a-z0-9]{0,7})$/i);
    if (extMatch) exts.push(extMatch[1].toLowerCase());
  }
  return exts;
}

function isPureDocOnlyScript(text) {
  if (BINARY_ARTIFACT_RE.test(text)) return false;
  const exts = extractFileExtensionsFromPaths(text);
  if (exts.length === 0) return false;
  return exts.some((e) => DOC_ONLY_COPY_RE.test(e)) && exts.every((e) => DOC_ONLY_COPY_RE.test(e));
}

function evalSimpleShellExpr(rawExpr, vars) {
  let expr = String(rawExpr || '').trim();
  if (/GetFolderPath\s*\(\s*['"]Desktop['"]\s*\)|SpecialFolder(?:\.|::)Desktop/i.test(expr)) {
    return '$env:USERPROFILE/Desktop';
  }
  expr = expr.replace(/^\(([\s\S]+)\)$/, '$1').trim();
  const joinMatch = expr.match(/^Join-Path\s+(.+)$/i);
  if (joinMatch) {
    const tokens = tokenizeCommandArgs(joinMatch[1]);
    const parts = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (/^(?:-Path|-ChildPath|-AdditionalChildPath)$/i.test(tok) && tokens[i + 1]) {
        parts.push(resolveShellVars(tokens[++i], vars));
        continue;
      }
      if (tok.startsWith('-')) continue;
      parts.push(resolveShellVars(tok, vars));
    }
    if (parts.length >= 2) {
      return parts
        .map((p, idx) => (idx === 0 ? p.replace(/[\\/]+$/, '') : p.replace(/^[\\/]+/, '')))
        .join('/');
    }
  }
  return resolveShellVars(expr.replace(/^["']|["']$/g, ''), vars);
}

function resolveShellVars(val, vars) {
  let out = String(val || '').trim();
  if (!out || !vars || vars.size === 0) return out;
  for (let round = 0; round < 4; round++) {
    const before = out;
    out = out.replace(/\(\s*(Join-Path\s+[^()\r\n]+)\)/gi, (_, inner) => evalSimpleShellExpr(inner, vars));
    const direct = vars.get(out.toLowerCase());
    if (direct !== undefined) {
      out = direct;
    } else {
      out = out.replace(/\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)/g, (m, braced, plain) => {
        const key = `$${(braced || plain).toLowerCase()}`;
        return vars.has(key) ? vars.get(key) : m;
      });
    }
    if (out === before) break;
  }
  return out;
}

function collectShellAssignments(segments) {
  const vars = new Map();
  for (const seg of segments) {
    const trimmed = String(seg || '').trim();
    const psM = trimmed.match(/^\$([A-Za-z_]\w*)\s*=\s*(.+)$/);
    if (psM) {
      vars.set(`$${psM[1].toLowerCase()}`, evalSimpleShellExpr(psM[2], vars));
      continue;
    }
    const posixM = trimmed.match(/^(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.+)$/);
    if (posixM) {
      vars.set(`$${posixM[1].toLowerCase()}`, evalSimpleShellExpr(posixM[2], vars));
    }
  }
  return vars;
}

export function isDesktopDeliveryCommand(cmd) {
  const raw = String(cmd || '').trim();
  if (!raw) return false;
  const segments = unwrapSubshellCommands(raw);
  const vars = collectShellAssignments(segments);
  const activeSegments = [];
  let anyCopyVerb = false;

  for (const seg of segments) {
    const head = extractSegmentHead(seg);
    const { rawHead, firstWord, argsRest, rest } = head;
    if (!firstWord) continue;
    if (isSafeReadOnlySegment(head, seg)) continue;
    if (firstWord === 'git') {
      const gitSub = stripQuotedText(argsRest).trim().split(/\s+/).find((tok) => tok && !tok.startsWith('-'));
      if (!gitSub || NON_BUILD_GIT_SUBCMDS.has(gitSub.toLowerCase())) continue;
    }

    const hasScriptCopy = SCRIPT_COPY_CALL_RE.test(rest);
    if (firstWord === 'node' && !hasScriptCopy) {
      const unquotedNode = stripQuotedText(argsRest);
      if (/(?:^|\s)--test(?:\s|$)/.test(unquotedNode)) continue;
    }

    const expandedSeg = resolveShellVars(seg, vars);
    activeSegments.push(expandedSeg);

    const hasGnuInstall =
      firstWord === 'install' &&
      !rawHead.includes('.') &&
      argsRest.trim().split(/\s+/).filter((tok) => tok && !tok.startsWith('-')).length >= 2;
    const hasWriteOut = /\b(?:Out-File|Set-Content)\b|\[(?:System\.)?IO\.File\]::WriteAllBytes\b/i.test(rest);
    const hasCopyVerb =
      SHELL_COPY_FIRST_WORDS.has(firstWord) ||
      hasGnuInstall ||
      hasScriptCopy ||
      SUBSHELL_COPY_VERB_RE.test(stripQuotedText(rest)) ||
      hasWriteOut;
    if (hasCopyVerb) anyCopyVerb = true;

    if (!hasCopyVerb) continue;
    const inspect = `${rest}\n${expandedSeg}`;
    if (!DESKTOP_COPY_TARGET_RE.test(inspect)) continue;
    if (DOC_ONLY_COPY_RE.test(inspect) && !BINARY_ARTIFACT_RE.test(inspect) && !BUILD_DIR_HINT_RE.test(inspect)) {
      continue;
    }
    if (BINARY_ARTIFACT_RE.test(inspect) || BUILD_DIR_HINT_RE.test(inspect)) {
      if (isPureDocOnlyScript(expandedSeg)) continue;
      return true;
    }
  }

  if (activeSegments.length > 1 && anyCopyVerb) {
    const activeScript = activeSegments.join('\n');
    if (
      DESKTOP_COPY_TARGET_RE.test(activeScript) &&
      (BINARY_ARTIFACT_RE.test(activeScript) || BUILD_DIR_HINT_RE.test(activeScript))
    ) {
      if (isPureDocOnlyScript(activeScript)) return false;
      return true;
    }
  }

  return false;
}

function extractCopyDestinationToken(head, rest, vars) {
  const scriptCallMatch = rest.match(
    /(?:copyFileSync|cpSync|renameSync|fs\.promises\.(?:copyFile|rename)|shutil\.copy(?:2|file|tree)?|shutil\.move|\[(?:System\.)?IO\.File\]::(?:Copy|Move))\s*\(\s*[^,]+,\s*([^,)]+)/i,
  );
  if (scriptCallMatch) {
    return resolveShellVars(scriptCallMatch[1].trim().replace(/^["']|["']$/g, ''), vars);
  }

  const expandedArgsRest = head.argsRest.replace(
    /\((?:\s*)(Join-Path\s+[^()\r\n]+)\)/gi,
    (_, inner) => `"${evalSimpleShellExpr(inner, vars).replace(/"/g, '\\"')}"`,
  );
  const tokens = tokenizeCommandArgs(expandedArgsRest);
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (/^(?:-Destination|-DestinationPath|-Dest|-t|--target-directory)$/i.test(tok) && tokens[i + 1]) {
      return resolveShellVars(tokens[i + 1], vars);
    }
    const eq = tok.match(/^(?:--target-directory|-Destination|-DestinationPath)=(.+)$/i);
    if (eq) return resolveShellVars(eq[1], vars);
  }

  const positionals = [];
  let hasExplicitSource = false;
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (/^(?:-Path|-LiteralPath|-Source)$/i.test(tok)) {
      hasExplicitSource = true;
      i++;
      continue;
    }
    if (/^(?:-Filter|-Include|-Exclude)$/i.test(tok)) {
      i++;
      continue;
    }
    if (tok.startsWith('-') || (head.firstWord === 'robocopy' && tok.startsWith('/')) || (head.firstWord === 'xcopy' && tok.startsWith('/'))) {
      continue;
    }
    positionals.push(tok);
  }
  if (positionals.length < 2) {
    if (hasExplicitSource && positionals.length === 1) {
      return resolveShellVars(positionals[0], vars);
    }
    return '';
  }
  const rawDest = head.firstWord === 'robocopy' ? positionals[1] : positionals[positionals.length - 1];
  return resolveShellVars(rawDest, vars);
}

function isDestinationExternalToWorkspace(destToken, workspaceDir) {
  const dest = String(destToken || '').trim();
  if (!dest) return false;
  if (DESKTOP_COPY_TARGET_RE.test(dest)) return false;
  if (TEMP_DIR_PATH_RE.test(dest)) return false;

  const sysTmpNorm = normalizePathKey(tmpdir());
  const looksAbsWin = /^[A-Za-z]:[\\/]/.test(dest) || /^\\\\/.test(dest);
  const looksAbsPosix = dest.startsWith('/') || dest.startsWith('~/') || dest.startsWith('~\\');

  if (SYSTEM_INSTALL_PATH_RE.test(dest)) {
    return true;
  }

  if (!looksAbsWin && !looksAbsPosix && !dest.startsWith('..')) {
    return false;
  }

  if (looksAbsWin || looksAbsPosix) {
    const expanded = dest.startsWith('~') ? join(homedir(), dest.slice(2)) : dest;
    const destKey = normalizePathKey(expanded);
    if (destKey === sysTmpNorm || destKey.startsWith(`${sysTmpNorm}/`)) return false;
    if (workspaceDir) {
      const wsKey = normalizePathKey(workspaceDir);
      if (destKey === wsKey || destKey.startsWith(`${wsKey}/`)) return false;
    }
    return true;
  }

  if (workspaceDir) {
    const resolvedDest = resolve(workspaceDir, dest);
    const destKey = normalizePathKey(resolvedDest);
    if (destKey === sysTmpNorm || destKey.startsWith(`${sysTmpNorm}/`)) return false;
    const wsKey = normalizePathKey(workspaceDir);
    if (destKey === wsKey || destKey.startsWith(`${wsKey}/`)) return false;
    return true;
  }
  return false;
}

export function isLiveInstallOrDeployCommand(cmd, workspaceDir = '', _depth = 0) {
  const raw = String(cmd || '').trim();
  if (!raw || _depth > 3) return { hit: false, kind: null, platforms: [] };

  const segments = unwrapSubshellCommands(raw);
  const vars = collectShellAssignments(segments);

  for (const seg of segments) {
    const head = extractSegmentHead(seg);
    const { rawHead, firstWord, argsRest, rest } = head;
    if (!firstWord) continue;
    if (isSafeReadOnlySegment(head, seg)) continue;
    if (firstWord === 'git') {
      const gitSub = stripQuotedText(argsRest).trim().split(/\s+/).find((tok) => tok && !tok.startsWith('-'));
      if (!gitSub || NON_BUILD_GIT_SUBCMDS.has(gitSub.toLowerCase())) continue;
    }
    if (firstWord === 'node' && !SCRIPT_COPY_CALL_RE.test(rest)) {
      const unquotedNode = stripQuotedText(argsRest);
      if (/(?:^|\s)--test(?:\s|$)/.test(unquotedNode)) continue;
    }

    const expandedRest = resolveShellVars(rest, vars);
    const inspectText = buildInspectableCommandText(head);
    const expandedHead = resolveShellVars(rawHead, vars);

    if (
      firstWord === 'adb' &&
      /\badb(?:\.exe)?(?:\s+(?:-[A-Za-z]\s+\S+|-[A-Za-z]))*\s+install(?:-(?:multiple|multi-package))?\b/i.test(inspectText)
    ) {
      return { hit: true, kind: 'adb_install', platforms: ['android'], detail: 'adb install' };
    }

    if (firstWord === 'msiexec' && /(?:^|\s)\/[ip]\b/i.test(inspectText)) {
      return { hit: true, kind: 'installer_exec', platforms: ['desktop'], detail: 'msiexec' };
    }

    if (INSTALLER_EXEC_NAME_RE.test(expandedHead)) {
      return { hit: true, kind: 'installer_exec', platforms: ['desktop'], detail: basename(expandedHead) };
    }

    if (firstWord === 'start-process' || firstWord === 'start' || firstWord === 'saps') {
      const tokens = tokenizeCommandArgs(argsRest);
      let filePath = '';
      const argParts = [];
      for (let i = 0; i < tokens.length; i++) {
        const tok = tokens[i];
        if (/^-FilePath$/i.test(tok) && tokens[i + 1]) {
          filePath = resolveShellVars(tokens[++i], vars);
          continue;
        }
        if (/^(?:-ArgumentList|-Args)$/i.test(tok) && tokens[i + 1]) {
          const rawList = resolveShellVars(tokens[++i], vars);
          argParts.push(rawList.replace(/,\s*/g, ' '));
          continue;
        }
        if (tok.startsWith('-')) {
          if (/^(?:-WorkingDirectory|-Verb|-WindowStyle)$/i.test(tok)) i++;
          continue;
        }
        if (!filePath) filePath = resolveShellVars(tok, vars);
        else argParts.push(resolveShellVars(tok, vars));
      }
      if (filePath) {
        if (INSTALLER_EXEC_NAME_RE.test(filePath)) {
          return { hit: true, kind: 'installer_exec', platforms: ['desktop'], detail: basename(filePath) };
        }
        const synthetic = `${filePath} ${argParts.join(' ')}`.trim();
        const nested = isLiveInstallOrDeployCommand(synthetic, workspaceDir, _depth + 1);
        if (nested.hit) return nested;
      }
    }

    const hasScriptCopy = SCRIPT_COPY_CALL_RE.test(rest);
    const hasGnuInstall =
      firstWord === 'install' &&
      !rawHead.includes('.') &&
      argsRest.trim().split(/\s+/).filter((tok) => tok && !tok.startsWith('-')).length >= 2;
    const hasCopyVerb =
      SHELL_COPY_FIRST_WORDS.has(firstWord) ||
      hasGnuInstall ||
      hasScriptCopy ||
      SUBSHELL_COPY_VERB_RE.test(stripQuotedText(rest));
    if (!hasCopyVerb) continue;

    if (!BINARY_ARTIFACT_RE.test(expandedRest) && !BUILD_DIR_HINT_RE.test(expandedRest)) continue;
    if (isPureDocOnlyScript(expandedRest)) continue;

    const destToken = extractCopyDestinationToken(head, rest, vars);
    if (!destToken) continue;
    if (isDestinationExternalToWorkspace(destToken, workspaceDir)) {
      const plats = /\.(?:apk|aab)\b/i.test(expandedRest) ? ['android'] : ['desktop'];
      return { hit: true, kind: 'external_binary_overwrite', platforms: plats, detail: destToken };
    }
  }

  return { hit: false, kind: null, platforms: [] };
}

function isCircuitBreakerBlockedGitOrGh(cmd) {
  for (const seg of unwrapSubshellCommands(cmd)) {
    const head = extractSegmentHead(seg);
    if (!head.firstWord) continue;
    if (isSafeReadOnlySegment(head, seg)) continue;

    if (head.firstWord === 'git') {
      const tokens = tokenizeCommandArgs(head.argsRest);
      let idx = 0;
      while (idx < tokens.length && tokens[idx].startsWith('-')) {
        if (/^(?:-C|-c|--git-dir|--work-tree|--namespace)$/.test(tokens[idx])) idx++;
        idx++;
      }
      const sub = (tokens[idx] || '').toLowerCase();
      const subArgs = tokens.slice(idx + 1);
      if (sub === 'push') {
        return { blocked: true, rule: 'CIRCUIT_BREAKER_BLOCKS_GIT_PUSH', label: 'git push' };
      }
      if (sub === 'tag') {
        if (subArgs.length === 0) continue;
        const hasWriteFlag = subArgs.some((t) =>
          /^(?:-a|--annotate|-s|--sign|-u|--local-user|-d|--delete|-f|--force|-m|--message|-F|--file)$/i.test(t),
        );
        const hasReadOnlyFlag = subArgs.some((t) =>
          /^(?:-l|--list|-v|--verify|--contains|--no-contains|--merged|--no-merged|--points-at|-n\d*)$/i.test(t),
        );
        if (!hasWriteFlag && hasReadOnlyFlag) continue;
        return { blocked: true, rule: 'CIRCUIT_BREAKER_BLOCKS_GIT_TAG', label: 'git tag' };
      }
    }

    if (head.firstWord === 'gh') {
      const tokens = tokenizeCommandArgs(head.argsRest);
      const nonFlag = [];
      for (let i = 0; i < tokens.length; i++) {
        const tok = tokens[i];
        if (tok.startsWith('-')) {
          if (/^(?:-R|--repo|--hostname|-H|-q|--jq|-t|--template)$/.test(tok) && !tok.includes('=')) i++;
          continue;
        }
        nonFlag.push(tok.toLowerCase());
      }
      if (nonFlag[0] === 'release' && ['create', 'upload', 'edit', 'delete'].includes(nonFlag[1])) {
        return { blocked: true, rule: 'CIRCUIT_BREAKER_BLOCKS_GH_RELEASE', label: `gh release ${nonFlag[1]}` };
      }
    }
  }
  return { blocked: false };
}

function invalidateByKill(state, now) {
  const monotonicInvalidatedAt = Math.max(now, (state.runtimeVerifyPassedAt || 0) + 1, (state.invalidatedAt || 0) + 1);
  state.invalidatedAt = monotonicInvalidatedAt;
  state.lastRuntimeVerifyFailed = true;
  state.lastRuntimeVerifyFailure = 'VERIFY_ABORTED_BY_KILL';
  state.runtimeVerifyPassedAt = 0;
  state.runtimeVerifyPlatforms = {};
  state.activeVerifyRun = null;
}

export function getFullAcceptCheckTargets(suiteInfo, requiredPlats, realPlatforms = []) {
  const targets = [];
  if (Array.isArray(requiredPlats) && requiredPlats.length > 0) {
    let hasUncoveredPlat = false;
    for (const plat of requiredPlats) {
      if (suiteInfo.byPlatform[plat]?.length > 0) {
        targets.push({ key: `full-accept-${plat}`, suites: suiteInfo.byPlatform[plat], platform: plat });
      } else {
        hasUncoveredPlat = true;
      }
    }
    if ((hasUncoveredPlat || targets.length === 0) && suiteInfo.general.length > 0) {
      targets.push({ key: 'full-accept', suites: suiteInfo.general, platform: null });
    }
    return targets;
  }

  if (suiteInfo.general.length > 0) {
    targets.push({ key: 'full-accept', suites: suiteInfo.general, platform: null });
    return targets;
  }
  for (const [plat, suites] of Object.entries(suiteInfo.byPlatform || {})) {
    if (suites.length > 0 && (realPlatforms.length === 0 || realPlatforms.includes(plat))) {
      targets.push({ key: `full-accept-${plat}`, suites, platform: plat });
    }
  }
  return targets;
}

function hasValidVerifySkillObject(val) {
  if (!val || typeof val !== 'object' || Array.isArray(val)) return false;
  return Object.values(val).some((v) => typeof v === 'string' && v.trim().length > 0);
}

function isValidVerifySkillDocument(text) {
  if (typeof text !== 'string' || !text.trim()) return false;
  const parsed = safeJsonParse(text, null);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return false;
  return hasValidVerifySkillObject(parsed.verifySkill);
}

function isValidVerifySkillReplacement(newText) {
  if (typeof newText !== 'string' || !newText.includes('verifySkill')) return false;
  if (/"?verifySkill"?\s*:\s*(?:null|false|""|''|\{\s*\}|\[\s*\])(?=\s*[,}\r\n]|$)/i.test(newText)) {
    return false;
  }
  const objMatch = newText.match(/"?verifySkill"?\s*:\s*(\{[^{}]*\})/s);
  if (objMatch) {
    const parsedObj = safeJsonParse(objMatch[1], null);
    if (parsedObj !== null) return hasValidVerifySkillObject(parsedObj);
    return /"[^"]+"\s*:\s*"[^"\s][^"]*"/.test(objMatch[1]);
  }
  return true;
}

function editMatchesTarget(editPath, targetInfo, workspaceDir) {
  if (!editPath || !targetInfo) return true;
  const abs = isAbsolute(editPath) ? resolve(editPath) : resolve(workspaceDir || process.cwd(), editPath);
  return normalizePathKey(abs) === normalizePathKey(targetInfo.abs);
}

function violatesVerifySkillPreservation(args, targetInfo = null, workspaceDir = '') {
  for (const key of ['Content', 'content', 'CodeContent']) {
    if (typeof args?.[key] === 'string' && !isValidVerifySkillDocument(args[key])) {
      return true;
    }
  }

  const checkPair = (oldText, newText) => {
    if (typeof oldText === 'string' && oldText.includes('verifySkill')) {
      return !isValidVerifySkillReplacement(typeof newText === 'string' ? newText : '');
    }
    return false;
  };

  if (checkPair(args?.TargetContent, args?.ReplacementContent ?? args?.Replacement)) return true;
  if (checkPair(args?.Target, args?.Replacement)) return true;
  if (checkPair(args?.old_string, args?.new_string)) return true;

  if (Array.isArray(args?.ReplacementChunks)) {
    for (const chunk of args.ReplacementChunks) {
      if (checkPair(chunk?.TargetContent, chunk?.ReplacementContent ?? chunk?.Replacement)) {
        return true;
      }
    }
  }

  if (Array.isArray(args?.edits)) {
    for (const e of args.edits) {
      if (!e || typeof e !== 'object') continue;
      if (typeof e.path === 'string' && e.path.trim() && !editMatchesTarget(e.path.trim(), targetInfo, workspaceDir)) {
        continue;
      }
      if (typeof e.create === 'string' && !isValidVerifySkillDocument(e.create)) {
        return true;
      }
      if (checkPair(e.old_string, e.new_string)) return true;
      if (checkPair(e.target, e.replacement)) return true;
      if (Array.isArray(e.hunks)) {
        for (const h of e.hunks) {
          if (checkPair(h?.target, h?.replacement)) return true;
        }
      }
    }
  }

  return false;
}

function assertFreshFreezeVerifyPass(
  workspaceDir,
  state,
  profile,
  hasGitDrift,
  requiredFreshSince,
  ruleName,
  actionDesc,
) {
  if (!profile || (requiredFreshSince <= 0 && !hasGitDrift)) return null;
  const contractInfo = findLatestTaskContract(workspaceDir);
  const taskId = contractInfo?.contract?.taskId || state.lastTaskId;
  const passPath = taskId ? join(workspaceDir, '.audit', `verify-pass-${taskId}.json`) : null;
  const passDoc = passPath && existsSync(passPath) ? safeJsonParse(readFileSync(passPath, 'utf8'), null) : null;
  const hasFreshFreezePass =
    passPath &&
    existsSync(passPath) &&
    statSync(passPath).mtimeMs >= (state.codeMutatedAt || 0) - 1500 &&
    passDoc?.ok === true &&
    !passDoc?.invalidatedByLaterFailure;
  if (hasFreshFreezePass) return null;
  logGateEvent({ event: 'pre-tool-deny', rule: ruleName, workspaceDir, taskId });
  return {
    decision: 'deny',
    reason: `【大师工坊物理拦截】当前项目已接入大师工坊治理体系，${actionDesc} \`studio-engine.mjs freeze-and-verify\` 并生成有效通过记录（.audit/verify-pass-${taskId || '<taskId>'}.json），严禁跳过治理引擎直接交付或装机！`,
  };
}

const GATE_EVIDENCE_SHELL_RE =
  /(?:verify-pass-|verify-latest-|delivery-qualified-|runtime-verify-|gate-circuit-breaker|studio-gate-states|\.audit[\\/]evidence[\\/][^\\/\s"'`]+\.json)/i;
const GATE_EVIDENCE_DIR_RE =
  /(?:^|[\\/\s"'`])(?:\.audit(?:[\\/]evidence)?|studio-gate-states)(?:[\\/]?$|[\\/\s"'`])/i;
const GLOBAL_HOOK_SHELL_RE =
  /(?:\.gemini[\\/]config[\\/](?:hooks\.json|tools[\\/]studio-)|\.claude[\\/](?:settings\.json|tools[\\/]studio-)|\.cursor[\\/](?:hooks\.json|tools[\\/]studio-))/i;
const STUDIO_PROJECT_PATH_RE = /(?:^|[\\/\s"'`])(?:\.agents[\\/])?studio-project\.json(?:$|[\\/\s"'`])/i;

const SHELL_DELETE_HEADS = new Set(['rm', 'del', 'erase', 'remove-item', 'ri', 'rmdir', 'rd']);
const SHELL_MOVE_HEADS = new Set(['mv', 'move', 'move-item', 'mi', 'rename-item', 'rni']);
const SHELL_COPY_WRITE_HEADS = new Set(['cp', 'copy', 'copy-item', 'cpi']);
const SHELL_CONTENT_WRITE_HEADS = new Set([
  'set-content',
  'sc',
  'add-content',
  'ac',
  'clear-content',
  'clc',
  'out-file',
  'tee',
  'truncate',
  'sed',
]);
const EXTRA_WRITE_VERB_RE =
  /\b(?:rmdir|rd|cpSync|renameSync|shutil\.move|shutil\.copy(?:2|file|tree)?)\b|\[(?:System\.)?IO\.(?:File|Directory)\]::(?:Copy|Move|Delete)\b/i;

function classifyProtectedTarget(rawTarget, { allowDirDelete = false } = {}) {
  const val = String(rawTarget || '').trim().replace(/^["']|["']$/g, '');
  if (!val) return null;
  if (GATE_EVIDENCE_SHELL_RE.test(val) || (allowDirDelete && GATE_EVIDENCE_DIR_RE.test(val))) {
    return 'SHELL_TAMPER_GATE_EVIDENCE';
  }
  if (GLOBAL_HOOK_SHELL_RE.test(val)) {
    return 'SHELL_TAMPER_GLOBAL_HOOKS';
  }
  if (allowDirDelete && STUDIO_PROJECT_PATH_RE.test(val)) {
    return 'SHELL_DELETE_STUDIO_PROJECT';
  }
  return null;
}

function segmentMentionsProtected(text) {
  const s = String(text || '');
  if (GATE_EVIDENCE_SHELL_RE.test(s) || GATE_EVIDENCE_DIR_RE.test(s)) return 'SHELL_TAMPER_GATE_EVIDENCE';
  if (GLOBAL_HOOK_SHELL_RE.test(s)) return 'SHELL_TAMPER_GLOBAL_HOOKS';
  if (STUDIO_PROJECT_PATH_RE.test(s)) return 'SHELL_DELETE_STUDIO_PROJECT';
  return null;
}

function hasParentTraversal(str) {
  return /(?:^|[\\/])\.\.(?:$|[\\/])/.test(String(str || ''));
}

function hasUnresolvedUnsafeVar(str) {
  const masked = String(str || '').replace(
    /\$env:(?:TEMP|TMP)\b|%(?:TEMP|TMP)%|\$\{(?:TMPDIR|TEMP|TMP)\}|\$(?:TMPDIR|TEMP|TMP)\b/gi,
    'SAFE_TMP',
  );
  return /\$\{|\$\(|`|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%/.test(masked);
}

function extractShellRedirectionTargets(seg) {
  const text = String(seg || '');
  const targets = [];
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (quote === '"' && (ch === '\\' || ch === '`') && i + 1 < text.length) {
        i++;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch !== '>') continue;
    const prev = i > 0 ? text[i - 1] : '';
    const next = text[i + 1] || '';
    if (prev === '=' || prev === '-' || prev === '!' || prev === '<') continue;
    if (next === '=') continue;
    let j = i + 1;
    if (next === '>' || next === '|') j++;
    while (j < text.length && /\s/.test(text[j])) j++;
    if (text[j] === '&') {
      i = j;
      continue;
    }
    let tok = '';
    if (text[j] === '"' || text[j] === "'") {
      const q = text[j++];
      tok += q;
      while (j < text.length) {
        const c = text[j++];
        tok += c;
        if (q === '"' && (c === '\\' || c === '`') && j < text.length) {
          tok += text[j++];
          continue;
        }
        if (c === q) break;
      }
    } else {
      while (j < text.length && !/[\s;|&<>]/.test(text[j])) {
        tok += text[j++];
      }
    }
    i = j - 1;
    const bare = tok.trim().replace(/^["']|["']$/g, '');
    if (!bare || /^(?:\/dev\/null|nul|\$null)$/i.test(bare)) continue;
    targets.push(tok.trim());
  }
  return targets;
}

function stripRedirectionsFromSegment(seg) {
  const text = String(seg || '');
  let out = '';
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      out += ch;
      if (quote === '"' && (ch === '\\' || ch === '`') && i + 1 < text.length) {
        out += text[++i];
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      out += ch;
      continue;
    }
    if (ch === '>') {
      const prev = i > 0 ? text[i - 1] : '';
      const next = text[i + 1] || '';
      if (prev !== '=' && prev !== '-' && prev !== '!' && prev !== '<' && next !== '=') {
        if (/[0-9&*]/.test(prev) && (out.length === 1 || /\s/.test(out[out.length - 2]))) {
          out = out.slice(0, -1);
        }
        let j = i + 1;
        if (next === '>' || next === '|') j++;
        while (j < text.length && /\s/.test(text[j])) j++;
        if (text[j] === '&') {
          j++;
          while (j < text.length && /[0-9]/.test(text[j])) j++;
        } else if (text[j] === '"' || text[j] === "'") {
          const q = text[j++];
          while (j < text.length) {
            const c = text[j++];
            if (q === '"' && (c === '\\' || c === '`') && j < text.length) {
              j++;
              continue;
            }
            if (c === q) break;
          }
        } else {
          while (j < text.length && !/[\s;|&<>]/.test(text[j])) j++;
        }
        out += ' ';
        i = j - 1;
        continue;
      }
    }
    out += ch;
  }
  return out.trim();
}

function extractBalancedCallArgs(text, openParenIdx) {
  let depth = 1;
  let quote = null;
  const args = [];
  let cur = '';
  let i = openParenIdx + 1;
  for (; i < text.length && depth > 0; i++) {
    const ch = text[i];
    if (quote) {
      cur += ch;
      if ((quote === '"' || quote === '`') && (ch === '\\' || ch === '`') && i + 1 < text.length) {
        cur += text[++i];
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      depth++;
      cur += ch;
      continue;
    }
    if (ch === ')' || ch === ']' || ch === '}') {
      depth--;
      if (depth === 0) {
        if (cur.trim()) args.push(cur.trim());
        return { args, endIdx: i + 1 };
      }
      cur += ch;
      continue;
    }
    if (ch === ',' && depth === 1) {
      args.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  return null;
}

function parseStaticStringLiteral(rawExpr) {
  let s = String(rawExpr || '').trim();
  if (/^[rRbBuUfF]?["']/.test(s) && !/^[fF]["']/.test(s)) {
    if (/^[rRbBuU]/.test(s)) s = s.slice(1);
  }
  if (s.length < 2) return null;
  const q = s[0];
  if ((q !== '"' && q !== "'" && q !== '`') || s[s.length - 1] !== q) return null;
  const inner = s.slice(1, -1);
  if (q === '`' && inner.includes('${')) return null;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if ((q === '"' || q === '`') && ch === '\\' && i + 1 < inner.length) {
      i++;
      continue;
    }
    if (ch === q) return null;
  }
  return inner.replace(/\\(["'\\])/g, '$1');
}

const SAFE_TEMP_BASE_EXPR_RE =
  /^(?:process\.env\.(?:TEMP|TMP|TMPDIR)|process\.env\[['"](?:TEMP|TMP|TMPDIR)['"]\]|(?:os\.)?tmpdir\s*\(\s*\)|tempfile\.gettempdir\s*\(\s*\)|os\.environ\[['"](?:TEMP|TMP|TMPDIR)['"]\]|os\.environ\.get\s*\(\s*['"](?:TEMP|TMP|TMPDIR)['"]\s*(?:,\s*['"][^'"]*['"]\s*)?\)|os\.getenv\s*\(\s*['"](?:TEMP|TMP|TMPDIR)['"]\s*\)|\$env:(?:TEMP|TMP)|\[(?:System\.)?IO\.Path\]::GetTempPath\s*\(\s*\))$/i;

function isProvenSafeWriteArgExpr(rawExpr, vars, { allowDirDelete = false } = {}) {
  let expr = String(rawExpr || '').trim();
  if (!expr) return false;
  while (expr.startsWith('(') && expr.endsWith(')')) {
    const inner = extractBalancedCallArgs(expr, 0);
    if (inner && inner.endIdx === expr.length && inner.args.length === 1) {
      expr = inner.args[0].trim();
    } else {
      break;
    }
  }

  const lit = parseStaticStringLiteral(expr);
  if (lit !== null) {
    const exp = resolveShellVars(lit, vars);
    if (!exp || hasParentTraversal(exp) || hasUnresolvedUnsafeVar(exp)) return false;
    return classifyProtectedTarget(exp, { allowDirDelete }) === null;
  }

  const joinCallMatch = expr.match(
    /^(?:(?:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*|require\s*\(\s*['"](?:node:)?path['"]\s*\))\.)?(?:join|resolve|Path)\s*\(/i,
  );
  if (joinCallMatch) {
    const openIdx = joinCallMatch[0].length - 1;
    const parsed = extractBalancedCallArgs(expr, openIdx);
    if (!parsed || parsed.endIdx !== expr.length || parsed.args.length < 2) return false;
    const baseArg = parsed.args[0].trim();
    if (!SAFE_TEMP_BASE_EXPR_RE.test(baseArg)) return false;
    const parts = [];
    for (let i = 1; i < parsed.args.length; i++) {
      const partLit = parseStaticStringLiteral(parsed.args[i]);
      if (partLit === null) return false;
      parts.push(partLit);
    }
    const joined = `SAFE_TMP/${parts.join('/')}`;
    if (hasParentTraversal(joined) || hasUnresolvedUnsafeVar(joined)) return false;
    return classifyProtectedTarget(joined, { allowDirDelete }) === null;
  }

  const pyPathDiv = expr.match(/^Path\s*\(\s*([^)]+)\)\s*\/\s*(.+)$/i);
  if (pyPathDiv && SAFE_TEMP_BASE_EXPR_RE.test(pyPathDiv[1].trim())) {
    const segs = pyPathDiv[2].split('/').map((x) => parseStaticStringLiteral(x.trim()));
    if (segs.length > 0 && segs.every((x) => x !== null)) {
      const joined = `SAFE_TMP/${segs.join('/')}`;
      if (!hasParentTraversal(joined) && !hasUnresolvedUnsafeVar(joined)) {
        return classifyProtectedTarget(joined, { allowDirDelete }) === null;
      }
    }
  }

  const psJoin = expr.match(/^Join-Path\s+(.+)$/i);
  if (psJoin) {
    const tokens = tokenizeCommandArgs(psJoin[1]).filter((t) => !/^(?:-Path|-ChildPath|-AdditionalChildPath)$/i.test(t));
    if (tokens.length >= 2 && SAFE_TEMP_BASE_EXPR_RE.test(tokens[0])) {
      const restParts = tokens.slice(1);
      if (restParts.every((p) => !hasUnresolvedUnsafeVar(p) && !hasParentTraversal(p))) {
        const joined = `SAFE_TMP/${restParts.join('/')}`;
        return classifyProtectedTarget(joined, { allowDirDelete }) === null;
      }
    }
  }

  const plusMatch = expr.match(/^(.+?)\s*\+\s*(.+)$/);
  if (plusMatch && SAFE_TEMP_BASE_EXPR_RE.test(plusMatch[1].trim())) {
    const suffixLit = parseStaticStringLiteral(plusMatch[2].trim());
    if (suffixLit !== null) {
      const joined = `SAFE_TMP/${suffixLit.replace(/^[\\/]+/, '')}`;
      if (!hasParentTraversal(joined) && !hasUnresolvedUnsafeVar(joined)) {
        return classifyProtectedTarget(joined, { allowDirDelete }) === null;
      }
    }
  }

  if (expr.startsWith('`') && expr.endsWith('`')) {
    const tpl = expr.slice(1, -1);
    const tplMatch = tpl.match(/^\$\{([^}]+)\}([\\/][^$`]*)$/);
    if (tplMatch && SAFE_TEMP_BASE_EXPR_RE.test(tplMatch[1].trim())) {
      const joined = `SAFE_TMP${tplMatch[2]}`;
      if (!hasParentTraversal(joined) && !hasUnresolvedUnsafeVar(joined)) {
        return classifyProtectedTarget(joined, { allowDirDelete }) === null;
      }
    }
  }

  return false;
}

const SCRIPT_WRITE_CALL_RE =
  /(?:\b(?:fs(?:\.promises)?\.)?(writeFileSync|appendFileSync|unlinkSync|rmSync|renameSync|copyFileSync|cpSync|writeFile|appendFile|unlink|rm|rename|copyFile|createWriteStream)\s*\(|\b(os\.(?:remove|unlink)|shutil\.(?:rmtree|move|copy2|copyfile|copytree|copy))\s*\(|\b(open)\s*\(|\.(write_text|write_bytes)\s*\(|\[(?:System\.)?IO\.(?:File|Directory)\]::(WriteAllText|WriteAllBytes|AppendAllText|Delete|Copy|Move)\s*\()/gi;

function extractScriptWriteChecks(scriptText) {
  const checks = [];
  const text = String(scriptText || '');
  SCRIPT_WRITE_CALL_RE.lastIndex = 0;
  let m;
  while ((m = SCRIPT_WRITE_CALL_RE.exec(text)) !== null) {
    const fnName = (m[1] || m[2] || m[3] || m[4] || m[5] || '').toLowerCase();
    const openIdx = m.index + m[0].length - 1;
    const parsed = extractBalancedCallArgs(text, openIdx);
    if (!parsed) return null;

    if (fnName === 'write_text' || fnName === 'write_bytes') {
      const prefix = text.slice(0, m.index).trimEnd();
      let receiver = '';
      if (prefix.endsWith(')')) {
        let depth = 0;
        let start = prefix.length - 1;
        for (; start >= 0; start--) {
          if (prefix[start] === ')') depth++;
          else if (prefix[start] === '(') {
            depth--;
            if (depth === 0) break;
          }
        }
        let headStart = start;
        while (headStart > 0 && /[A-Za-z0-9_.]/.test(prefix[headStart - 1])) headStart--;
        receiver = prefix.slice(headStart).trim();
      }
      checks.push({ expr: receiver, allowDirDelete: false });
      continue;
    }

    if (fnName === 'open') {
      const modeArg = parsed.args[1] || parsed.args.find((a) => /^mode\s*=/i.test(a)) || '';
      if (modeArg && !/['"][wax+][bt+]*['"]/.test(modeArg)) continue;
      if (!modeArg) continue;
      checks.push({ expr: parsed.args[0] || '', allowDirDelete: false });
      continue;
    }

    if (fnName === 'renamesync' || fnName === 'rename' || fnName === 'shutil.move' || fnName === 'move') {
      checks.push({ expr: parsed.args[0] || '', allowDirDelete: true });
      checks.push({ expr: parsed.args[1] || '', allowDirDelete: true });
      continue;
    }

    if (
      fnName === 'copyfilesync' ||
      fnName === 'copyfile' ||
      fnName === 'cpsync' ||
      fnName.startsWith('shutil.copy') ||
      fnName === 'copy'
    ) {
      checks.push({ expr: parsed.args[1] || '', allowDirDelete: false });
      continue;
    }

    const isDel =
      fnName === 'unlinksync' ||
      fnName === 'unlink' ||
      fnName === 'rmsync' ||
      fnName === 'rm' ||
      fnName === 'os.remove' ||
      fnName === 'os.unlink' ||
      fnName === 'shutil.rmtree' ||
      fnName === 'delete';
    checks.push({ expr: parsed.args[0] || '', allowDirDelete: isDel });
  }
  return checks;
}

function extractShellWriteCommandTargets(head, segWithoutRedir, vars) {
  const fw = head.firstWord;
  const cleanedHead = extractSegmentHead(segWithoutRedir);
  const expandedArgsRest = cleanedHead.argsRest.replace(
    /\((?:\s*)(Join-Path\s+[^()\r\n]+)\)/gi,
    (_, inner) => `"${evalSimpleShellExpr(inner, vars).replace(/"/g, '\\"')}"`,
  );
  const tokens = tokenizeCommandArgs(expandedArgsRest);

  if (SHELL_COPY_WRITE_HEADS.has(fw)) {
    const dests = [];
    const positionals = [];
    let hasExplicitSource = false;
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (/^(?:-Destination|-DestinationPath|-Dest|-t|--target-directory)$/i.test(tok) && tokens[i + 1]) {
        dests.push(tokens[++i]);
        continue;
      }
      const eq = tok.match(/^(?:--target-directory|-Destination|-DestinationPath)=(.+)$/i);
      if (eq) {
        dests.push(eq[1]);
        continue;
      }
      if (/^(?:-Path|-LiteralPath|-Source)$/i.test(tok)) {
        hasExplicitSource = true;
        i++;
        continue;
      }
      if (/^(?:-Filter|-Include|-Exclude|-Encoding)$/i.test(tok)) {
        i++;
        continue;
      }
      if (tok.startsWith('-')) continue;
      positionals.push(tok);
    }
    if (dests.length > 0) return dests;
    if (positionals.length >= 2) return [positionals[positionals.length - 1]];
    if (hasExplicitSource && positionals.length === 1) return [positionals[0]];
    return [];
  }

  if (SHELL_MOVE_HEADS.has(fw)) {
    const targets = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (/^(?:-Path|-LiteralPath|-Destination|-NewName)$/i.test(tok) && tokens[i + 1]) {
        targets.push(tokens[++i]);
        continue;
      }
      const eq = tok.match(/^(?:-Path|-LiteralPath|-Destination|-NewName)=(.+)$/i);
      if (eq) {
        targets.push(eq[1]);
        continue;
      }
      if (/^(?:-Filter|-Include|-Exclude)$/i.test(tok)) {
        i++;
        continue;
      }
      if (tok.startsWith('-')) continue;
      targets.push(tok);
    }
    return targets;
  }

  if (fw === 'sed') {
    const files = [];
    let hasInlineScriptFlag = false;
    let skippedFirstPositionalExpr = false;
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (/^(?:-e|-f|--expression|--file)$/i.test(tok)) {
        hasInlineScriptFlag = true;
        i++;
        continue;
      }
      if (tok.startsWith('-')) continue;
      if (!hasInlineScriptFlag && !skippedFirstPositionalExpr) {
        skippedFirstPositionalExpr = true;
        continue;
      }
      files.push(tok);
    }
    return files;
  }

  const explicitPaths = [];
  const positionals = [];
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (/^(?:-Path|-LiteralPath|-FilePath)$/i.test(tok) && tokens[i + 1]) {
      explicitPaths.push(tokens[++i]);
      continue;
    }
    const eq = tok.match(/^(?:-Path|-LiteralPath|-FilePath)=(.+)$/i);
    if (eq) {
      explicitPaths.push(eq[1]);
      continue;
    }
    if (/^(?:-Value|-Encoding|-Filter|-Include|-Exclude|-Width|-s|--size)$/i.test(tok)) {
      i++;
      continue;
    }
    if (tok.startsWith('-')) continue;
    positionals.push(tok);
  }
  if (explicitPaths.length > 0) return explicitPaths;
  if (fw === 'set-content' || fw === 'sc' || fw === 'add-content' || fw === 'ac') {
    return positionals.length > 0 ? [positionals[0]] : [];
  }
  return positionals;
}

export function detectShellProtectedWriteTamper(cmd) {
  const raw = String(cmd || '').trim();
  if (!raw) return { tampered: false };

  const leafSegments = unwrapSubshellCommands(raw, 0, { leafOnly: true });
  const vars = collectShellAssignments(leafSegments);

  for (const seg of leafSegments) {
    const head = extractSegmentHead(seg);
    const unquotedSeg = head.firstWord
      ? `${head.firstWord} ${stripQuotedText(head.argsRest)}`.trim()
      : stripQuotedText(seg);

    if (isTrustedNodeToolSegment(head, unquotedSeg)) continue;

    const expandedSeg = resolveShellVars(seg, vars);
    const isTrustedInst = isTrustedInstallerSegment(head, unquotedSeg);
    const mentionRule = segmentMentionsProtected(expandedSeg) || segmentMentionsProtected(seg);

    const redirTargets = extractShellRedirectionTargets(seg);
    for (const rt of redirTargets) {
      if (hasShellCommandSubstitution(rt) && mentionRule) {
        if (!(mentionRule === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst)) {
          return { tampered: true, rule: mentionRule, detail: rt };
        }
      }
      const expandedRt = resolveShellVars(rt, vars).replace(/^["']|["']$/g, '');
      const hitRule = classifyProtectedTarget(expandedRt, { allowDirDelete: false });
      if (hitRule && !(hitRule === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst)) {
        return { tampered: true, rule: hitRule, detail: expandedRt };
      }
      if ((hasUnresolvedUnsafeVar(expandedRt) || hasParentTraversal(expandedRt)) && mentionRule) {
        if (!(mentionRule === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst)) {
          return { tampered: true, rule: mentionRule, detail: expandedRt };
        }
      }
    }

    const hasExplicitWrite = SHELL_EXPLICIT_WRITE_RE.test(seg) || EXTRA_WRITE_VERB_RE.test(seg);
    if (!hasExplicitWrite) continue;
    if (!mentionRule) continue;
    if (mentionRule === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst) continue;

    if (hasShellCommandSubstitution(seg)) {
      return { tampered: true, rule: mentionRule, detail: 'command_substitution' };
    }

    const fw = head.firstWord;
    const isDeleteOrMoveHead = SHELL_DELETE_HEADS.has(fw) || SHELL_MOVE_HEADS.has(fw);
    const isShellWriteHead = isDeleteOrMoveHead || SHELL_COPY_WRITE_HEADS.has(fw) || SHELL_CONTENT_WRITE_HEADS.has(fw);
    const hasInlineScriptCall =
      SCRIPT_WRITE_CALL_RE.test(seg) ||
      ((fw === 'node' || fw === 'python' || fw === 'python3' || fw === 'py') &&
        /(?:^|\s)(?:-e|--eval|-c)(?:\s|$)/.test(stripQuotedText(head.argsRest)));
    SCRIPT_WRITE_CALL_RE.lastIndex = 0;

    if (isShellWriteHead && !hasInlineScriptCall) {
      const segWithoutRedir = stripRedirectionsFromSegment(seg);
      const targets = extractShellWriteCommandTargets(head, segWithoutRedir, vars);
      if (targets.length === 0) {
        return { tampered: true, rule: mentionRule, detail: 'unresolved_write_target' };
      }
      for (const t of targets) {
        const exp = resolveShellVars(t, vars).replace(/^["']|["']$/g, '');
        if (!exp || hasParentTraversal(exp) || hasUnresolvedUnsafeVar(exp)) {
          return { tampered: true, rule: mentionRule, detail: exp || t };
        }
        const hit = classifyProtectedTarget(exp, { allowDirDelete: isDeleteOrMoveHead });
        if (hit && !(hit === 'SHELL_TAMPER_GLOBAL_HOOKS' && isTrustedInst)) {
          return { tampered: true, rule: hit, detail: exp };
        }
      }
      continue;
    }

    let scriptBody = seg;
    if (fw === 'node' || fw === 'python' || fw === 'python3' || fw === 'py') {
      const toks = tokenizeCommandArgs(head.argsRest);
      const codeParts = [];
      for (let i = 0; i < toks.length; i++) {
        if ((toks[i] === '-e' || toks[i] === '--eval' || toks[i] === '-c') && toks[i + 1]) {
          codeParts.push(toks[++i]);
        }
      }
      if (codeParts.length > 0) scriptBody = codeParts.join('\n');
    }

    const checks = extractScriptWriteChecks(scriptBody);
    if (!checks || checks.length === 0) {
      return { tampered: true, rule: mentionRule, detail: 'unproven_script_write' };
    }
    for (const chk of checks) {
      if (!isProvenSafeWriteArgExpr(chk.expr, vars, { allowDirDelete: chk.allowDirDelete })) {
        return { tampered: true, rule: mentionRule, detail: chk.expr || 'dynamic_write_arg' };
      }
    }
  }

  return { tampered: false };
}

export function evaluatePreToolGate(payload) {
  const toolName = getToolName(payload);
  const workspaceDir = resolveWorkspaceDir(payload);
  const args = getToolArgs(payload);

  if (SUBAGENT_TOOL_NAMES.has(toolName)) {
    const statePath = resolveWorkspaceStatePath(workspaceDir);
    const state = loadGateState(statePath, workspaceDir);
    const now = Date.now();
    prunePendingSubagents(state, now);
    const convId = getConversationId(payload);
    if (convId && !state.knownSubagentConversationIds.includes(convId)) {
      state.parentConversationId = convId;
    }
    const role = extractSubagentRoleFromArgs(args);
    state.pendingSubagentCalls.push({ role: role || null, startedAt: now });
    state.pendingSubagentCalls = state.pendingSubagentCalls.slice(-30);
    saveGateState(statePath, state);
    return { decision: 'allow' };
  }

  if (WRITE_TOOL_NAMES.has(toolName)) {
    const targets = extractEditedPaths(args, workspaceDir);
    for (const t of targets) {
      const chk = isProtectedWritePath(t.abs, workspaceDir);
      if (chk.blocked) {
        logGateEvent({ event: 'pre-tool-deny', rule: 'PROTECTED_FILE_TAMPER', toolName, target: t.rel });
        return { decision: 'deny', reason: chk.reason };
      }
      if (/(?:^|\/)\.agents\/studio-project\.json$/i.test(t.rel) && violatesVerifySkillPreservation(args, t, workspaceDir)) {
        logGateEvent({ event: 'pre-tool-deny', rule: 'STRIP_VERIFY_SKILL', target: t.rel });
        return {
          decision: 'deny',
          reason: '【大师工坊防篡改拦截】禁止清空或移除 .agents/studio-project.json 中的 verifySkill 配置！',
        };
      }
    }
    return { decision: 'allow' };
  }

  const cmds = getCommandList(args);
  if (cmds.length === 0) return { decision: 'allow' };

  const statePath = resolveWorkspaceStatePath(workspaceDir);
  const state = loadGateState(statePath, workspaceDir);
  const fp = captureWorkspaceGitFingerprint(workspaceDir);
  let stateDirty = false;
  if (!state.baselineTreeDigest && fp.digest) {
    state.baselineTreeDigest = fp.digest;
    state.baselineCapturedAt = Date.now();
    stateDirty = true;
  }

  const profile = loadStudioProjectProfile(workspaceDir);
  const suiteInfo = discoverFullAcceptSuitesByPlatform(workspaceDir, profile);
  const realPlatforms = detectProjectRealPlatforms(workspaceDir, profile);
  const cbStatus = readCircuitBreakerStatus(workspaceDir, state);
  const cbTripped = cbStatus.tripped;
  const requiredFreshSince = getRequiredFreshSince(state);
  const tauriProject = isTauriProject(workspaceDir);

  for (const cmd of cmds) {
    for (const seg of unwrapSubshellCommands(cmd)) {
      const head = extractSegmentHead(seg);
      const unquotedSeg = head.firstWord
        ? `${head.firstWord} ${stripQuotedText(head.argsRest)}`.trim()
        : stripQuotedText(seg);
      const isSafeGit =
        head.firstWord === 'git' &&
        (() => {
          const gitSub = stripQuotedText(head.argsRest).trim().split(/\s+/).find((tok) => tok && !tok.startsWith('-'));
          return !gitSub || NON_BUILD_GIT_SUBCMDS.has(gitSub.toLowerCase());
        })();
      const skipPassive = isSafeReadOnlySegment(head, seg) || isSafeGit;

      if (!skipPassive) {
        for (const r of GENERIC_DANGER_RULES) {
          const hit =
            r.kind === 'rm'
              ? (head.firstWord === 'rm' || head.firstWord === 'sudo') && r.re.test(seg)
              : r.re.test(unquotedSeg);
          if (hit) {
            if (stateDirty) saveGateState(statePath, state);
            return { decision: 'deny', reason: r.reason };
          }
        }
      }

      if (!skipPassive && tauriProject) {
        const isBareCargoRelease =
          /\bcargo\s+(?:build|b|rustc)\b/i.test(unquotedSeg) &&
          /(?:--release\b|-r\b|--profile(?:=|\s+)release\b)/i.test(unquotedSeg) &&
          !/\btauri\s+build\b/i.test(unquotedSeg) &&
          !/--features(?:=|\s+)["']?[^\r\n"']*custom-protocol/i.test(seg) &&
          !/\bcargo\s+test\b/i.test(unquotedSeg);
        if (isBareCargoRelease) {
          if (stateDirty) saveGateState(statePath, state);
          logGateEvent({ event: 'pre-tool-deny', rule: 'TAURI_BARE_CARGO_RELEASE', workspaceDir, cmd: cmd.slice(0, 180) });
          return {
            decision: 'deny',
            reason:
              '【大师工坊物理防呆拦截】检测到当前为 Tauri 桌面项目，禁止使用裸 `cargo build --release`！裸编译会漏掉 `custom-protocol` 嵌入式前端资源，编出连开发端口的黑屏空壳程序。请改用 `npx tauri build --no-bundle` 或项目正式构建脚本。',
          };
        }
      }
    }

    const tamper = detectShellProtectedWriteTamper(cmd);
    if (tamper.tampered) {
      if (stateDirty) saveGateState(statePath, state);
      if (tamper.rule === 'SHELL_TAMPER_GATE_EVIDENCE') {
        logGateEvent({ event: 'pre-tool-deny', rule: 'SHELL_TAMPER_GATE_EVIDENCE', workspaceDir, detail: tamper.detail });
        return {
          decision: 'deny',
          reason: '【大师工坊防篡改拦截】禁止通过 Shell 直接写入、伪造或删除门禁验证证据/熔断状态文件！请正规运行 `studio-engine.mjs` 或 `studio-delivery-gate-hook.mjs --run-verified`。',
        };
      }
      if (tamper.rule === 'SHELL_TAMPER_GLOBAL_HOOKS') {
        logGateEvent({ event: 'pre-tool-deny', rule: 'SHELL_TAMPER_GLOBAL_HOOKS', workspaceDir, detail: tamper.detail });
        return {
          decision: 'deny',
          reason: '【大师工坊自保护拦截】禁止通过 Shell 篡改或禁用全局监管钩子配置！请仅使用官方安装/升级脚本。',
        };
      }
      return {
        decision: 'deny',
        reason: '【大师工坊防篡改拦截】禁止删除 .agents/studio-project.json 逃避项目研发治理门禁！',
      };
    }

    if (cbTripped) {
      const cbGitGh = isCircuitBreakerBlockedGitOrGh(cmd);
      if (cbGitGh.blocked) {
        if (stateDirty) saveGateState(statePath, state);
        logGateEvent({ event: 'pre-tool-deny', rule: cbGitGh.rule, workspaceDir, cmd: cmd.slice(0, 140) });
        return {
          decision: 'deny',
          reason: `【大师工坊物理拦截 · 熔断红灯未解除】上轮门禁触发防死循环熔断，仍有未闭环红灯（.audit/gate-circuit-breaker.json），严禁执行 ${cbGitGh.label}！请先重跑全功能检测机器人并通过全绿 Stop 终审解除熔断。`,
        };
      }
    }

    const buildCls = classifyBuildOrReleaseCommand(cmd, profile);

    if (buildCls.kind === 'formal_release') {
      if (cbTripped) {
        const bypass = evaluateCircuitBreakerServerBypass({
          workspaceDir,
          cmd,
          buildCls,
          profile,
          state,
          fp,
          cbStatus,
          realPlatforms,
          requiredFreshSince,
        });
        if (!bypass.allowed) {
          if (stateDirty) saveGateState(statePath, state);
          if (bypass.code === 'MISSING_FULL_ACCEPT_ROBOT') {
            logGateEvent({ event: 'pre-tool-deny', rule: 'MISSING_FULL_ACCEPT_ROBOT', workspaceDir, phase: 'formal_release_cb', cmd: cmd.slice(0, 140) });
            return {
              decision: 'deny',
              reason: `【大师工坊物理拦截 · MISSING_FULL_ACCEPT_ROBOT】${bypass.reason}！严禁在缺少有效全功能检测机器人的情况下执行正式构建/发版。请先为本项目建设 L1/L2/L3 三层全自动检测机器人（产出合规 JSON 报告），并登记至 .agents/studio-project.json 的 commands.robot / commands.fullAccept 后再跑通验收！`,
            };
          }
          logGateEvent({ event: 'pre-tool-deny', rule: 'CIRCUIT_BREAKER_BLOCKS_FORMAL_RELEASE', code: bypass.code, workspaceDir, cmd: cmd.slice(0, 140) });
          return {
            decision: 'deny',
            reason: `【大师工坊物理拦截 · 熔断红灯未解除】上轮门禁触发防死循环熔断，仍有未闭环红灯（.audit/gate-circuit-breaker.json），严禁执行正式发版！（${bypass.reason}）请先逐项补齐验收并通过全绿 Stop 终审。`,
          };
        }
        logGateEvent({
          event: 'pre-tool-allow-cb-server-layered-unblock',
          workspaceDir,
          targetKey: bypass.targetKey,
          verifiedAtMs: bypass.verifiedAtMs,
          cmd: cmd.slice(0, 140),
        });
        appendDecisionTsv(workspaceDir, {
          agent: 'studio-delivery-gate',
          task: 'pre-tool:cb-server-layered-unblock',
          decision: `熔断期纯 server 单端分层放行 (${bypass.targetKey})`,
          verificationCmd: cmd,
          result: 'ALLOW_LAYERED_SERVER',
        });
      } else if (isCodeProject(workspaceDir)) {
        const relPlats = resolveFormalReleaseTargetPlatforms(buildCls, workspaceDir, profile, state, fp, realPlatforms);
        const readiness = resolveProjectRobotReadiness(workspaceDir, profile, relPlats, realPlatforms);
        if (readiness.status === 'MISSING_ROBOT') {
          if (stateDirty) saveGateState(statePath, state);
          logGateEvent({ event: 'pre-tool-deny', rule: 'MISSING_FULL_ACCEPT_ROBOT', workspaceDir, phase: 'formal_release', cmd: cmd.slice(0, 140) });
          return {
            decision: 'deny',
            reason: `【大师工坊物理拦截 · MISSING_FULL_ACCEPT_ROBOT】${readiness.reason}！严禁在缺少有效全功能检测机器人的情况下执行正式构建/发版。请先为本项目建设 L1/L2/L3 三层全自动检测机器人（产出合规 JSON 报告），并登记至 .agents/studio-project.json 的 commands.robot / commands.fullAccept 后再跑通验收！`,
          };
        }
        for (const tgt of readiness.targets) {
          const tgtFreshSince = getRequiredFreshSince(state, tgt.platform || tgt.key);
          const fullProof = inspectValidRuntimeProofOnDisk(workspaceDir, tgt.key, tgtFreshSince, fp.digest, state.invalidatedAt || 0);
          if (!fullProof.ok) {
            if (stateDirty) saveGateState(statePath, state);
            logGateEvent({ event: 'pre-tool-deny', rule: 'FORMAL_RELEASE_BEFORE_FULL_ACCEPT_ROBOT', workspaceDir, strict: buildCls.strictNoOverride, cmd: cmd.slice(0, 140) });
            const platArg = tgt.platform ? ` --platform ${tgt.platform}` : '';
            const exitHint = buildCls.strictNoOverride
              ? `此为硬正式发版命令（\`STUDIO_TEST_BUILD=1\` 不可绕过），必须先经 \`--run-verified --scope full-accept${platArg}\` 跑通全功能验收机器人 100% 全绿后再发版。`
              : `双路出口：① 若只需打测试/候选包以便自测，请加 \`--test\` / \`--debug\` 或前置 \`STUDIO_TEST_BUILD=1\` 走候选构建；② 若要正式构建发版，请先经 \`--run-verified --scope full-accept${platArg}\` 跑通全功能验收机器人 100% 全绿！`;
            return {
              decision: 'deny',
              reason: `【大师工坊物理拦截 · 未过全功能验收机器人禁止发布正式版】必须先由 AI 完整跑通本项目全功能验收机器人（${tgt.suites.join(' / ')}）并达到 100% 全绿（当前状态: ${fullProof.reason}）！${exitHint}`,
            };
          }
        }
      }
    }

    if (isDesktopDeliveryCommand(cmd)) {
      if (cbTripped) {
        if (stateDirty) saveGateState(statePath, state);
        logGateEvent({ event: 'pre-tool-deny', rule: 'CIRCUIT_BREAKER_BLOCKS_DESKTOP_COPY', workspaceDir });
        return {
          decision: 'deny',
          reason: '【大师工坊物理拦截 · 熔断红灯未解除】上轮门禁触发防死循环熔断，仍有未闭环红灯（.audit/gate-circuit-breaker.json），严禁向桌面复制交付测试版！请先逐项修通验收。',
        };
      }
      const hasGitDrift = Boolean(fp.digest && state.baselineTreeDigest && fp.digest !== state.baselineTreeDigest);
      const copyPlats = detectPlatformFromText(cmd);
      const targetPlat = copyPlats.includes('android') && !copyPlats.includes('desktop') ? 'android' : 'desktop';

      if (isCodeProject(workspaceDir)) {
        const readiness = resolveProjectRobotReadiness(workspaceDir, profile, [targetPlat], realPlatforms);
        if (readiness.status === 'MISSING_ROBOT') {
          if (stateDirty) saveGateState(statePath, state);
          logGateEvent({ event: 'pre-tool-deny', rule: 'MISSING_FULL_ACCEPT_ROBOT', workspaceDir, phase: 'desktop_delivery' });
          return {
            decision: 'deny',
            reason: `【大师工坊物理拦截 · MISSING_FULL_ACCEPT_ROBOT】${readiness.reason}！严禁在缺少全功能检测机器人的情况下向桌面投放可执行产物。请先建设三层全自动检测机器人并登记至 .agents/studio-project.json，跑通 100% 全绿后再投放桌面！`,
          };
        }
      }

      if (state.lastRuntimeVerifyFailed) {
        if (stateDirty) saveGateState(statePath, state);
        logGateEvent({ event: 'pre-tool-deny', rule: 'DESKTOP_COPY_AFTER_VERIFY_FAIL', workspaceDir });
        return {
          decision: 'deny',
          reason: `【大师工坊物理拦截】上一次真机/运行态验证已失败（${state.lastRuntimeVerifyFailure || '命令报错'}），严禁在未修通并重跑绿灯前把可执行产物复制到桌面交付！`,
        };
      }

      const reqPlats = computeRequiredPlatforms(workspaceDir, profile, state, fp);
      const targetFreshSince = getRequiredFreshSince(state, targetPlat);
      if (targetFreshSince > 0 || hasGitDrift || requiresRuntimeVerify(workspaceDir, profile, state, reqPlats)) {
        const diskProof = inspectValidRuntimeProofOnDisk(workspaceDir, targetPlat, targetFreshSince, fp.digest, state.invalidatedAt || 0);
        if (!diskProof.ok) {
          if (stateDirty) saveGateState(statePath, state);
          logGateEvent({ event: 'pre-tool-deny', rule: 'DESKTOP_COPY_BEFORE_RUNTIME_VERIFY', workspaceDir, targetPlat, detail: diskProof.reason });
          return {
            decision: 'deny',
            reason: `【大师工坊物理拦截】禁止将未经本轮最终构建后真机验证的 ${targetPlat} 产物复制到桌面（原因: ${diskProof.reason}）！请先用 \`node "${join(GEMINI_CONFIG_DIR, 'tools', 'studio-delivery-gate-hook.mjs')}" --run-verified --platform ${targetPlat} --project "${workspaceDir}" --artifact "<最终产物路径>" -- <真机探针命令>\` 实测通过后再投放桌面。`,
          };
        }
        const readiness = resolveProjectRobotReadiness(workspaceDir, profile, [targetPlat], realPlatforms);
        for (const tgt of readiness.targets) {
          const tgtFreshSince = getRequiredFreshSince(state, tgt.platform || tgt.key);
          const fullProof = inspectValidRuntimeProofOnDisk(workspaceDir, tgt.key, tgtFreshSince, fp.digest, state.invalidatedAt || 0);
          if (!fullProof.ok) {
            if (stateDirty) saveGateState(statePath, state);
            logGateEvent({ event: 'pre-tool-deny', rule: 'DESKTOP_COPY_BEFORE_FULL_ACCEPT_ROBOT', workspaceDir, suites: tgt.suites });
            return {
              decision: 'deny',
              reason: `【大师工坊物理拦截 · 严禁跳过全功能测试机器人】检测到本项目已内置全功能自动验收套件（${tgt.suites.join(' / ')}），禁止只用局部小脚本敷衍就把测试版放到桌面！请先通过 \`--run-verified --scope full-accept\` 完整跑通全功能机器人且 100% 全绿后再投放桌面！`,
            };
          }
        }
      }

      const freezeDeny = assertFreshFreezeVerifyPass(
        workspaceDir,
        state,
        profile,
        hasGitDrift,
        targetFreshSince,
        'DESKTOP_COPY_BEFORE_FREEZE_VERIFY',
        '向桌面投放测试版前必须先对最终代码跑通',
      );
      if (freezeDeny) {
        if (stateDirty) saveGateState(statePath, state);
        return freezeDeny;
      }
    }

    const liveInstall = isLiveInstallOrDeployCommand(cmd, workspaceDir);
    if (liveInstall.hit) {
      if (cbTripped) {
        if (stateDirty) saveGateState(statePath, state);
        logGateEvent({ event: 'pre-tool-deny', rule: 'CIRCUIT_BREAKER_BLOCKS_LIVE_INSTALL', workspaceDir, kind: liveInstall.kind });
        return {
          decision: 'deny',
          reason: `【大师工坊物理拦截 · 熔断红灯未解除】上轮门禁触发防死循环熔断，仍有未闭环红灯（.audit/gate-circuit-breaker.json），严禁执行本机/真机装机部署 (${liveInstall.kind})！请先补齐验收并通过全绿 Stop 终审。`,
        };
      }
      const targetPlats = liveInstall.platforms.length > 0 ? liveInstall.platforms : ['desktop'];
      if (isCodeProject(workspaceDir)) {
        const readiness = resolveProjectRobotReadiness(workspaceDir, profile, targetPlats, realPlatforms);
        if (readiness.status === 'MISSING_ROBOT') {
          if (stateDirty) saveGateState(statePath, state);
          logGateEvent({ event: 'pre-tool-deny', rule: 'MISSING_FULL_ACCEPT_ROBOT', workspaceDir, phase: 'live_install', kind: liveInstall.kind });
          return {
            decision: 'deny',
            reason: `【大师工坊物理拦截 · MISSING_FULL_ACCEPT_ROBOT】${readiness.reason}！严禁在缺少全功能检测机器人的情况下执行安装部署 (${liveInstall.kind})。请先建设三层全自动检测机器人并登记至 .agents/studio-project.json，跑通 100% 全绿后再装机！`,
          };
        }
        if (state.lastRuntimeVerifyFailed) {
          if (stateDirty) saveGateState(statePath, state);
          logGateEvent({ event: 'pre-tool-deny', rule: 'LIVE_INSTALL_AFTER_VERIFY_FAIL', workspaceDir, kind: liveInstall.kind });
          return {
            decision: 'deny',
            reason: `【大师工坊物理拦截】上一次真机/运行态验证已失败（${state.lastRuntimeVerifyFailure || '命令报错'}），严禁在未修通并重跑全绿前执行安装部署 (${liveInstall.kind})！`,
          };
        }
        for (const tgt of readiness.targets) {
          const tgtFreshSince = getRequiredFreshSince(state, tgt.platform || tgt.key);
          const fullProof = inspectValidRuntimeProofOnDisk(workspaceDir, tgt.key, tgtFreshSince, fp.digest, state.invalidatedAt || 0);
          if (!fullProof.ok) {
            if (stateDirty) saveGateState(statePath, state);
            logGateEvent({ event: 'pre-tool-deny', rule: 'LIVE_INSTALL_BEFORE_FULL_ACCEPT_ROBOT', workspaceDir, kind: liveInstall.kind, detail: fullProof.reason });
            const platArg = tgt.platform ? ` --platform ${tgt.platform}` : '';
            return {
              decision: 'deny',
              reason: `【大师工坊物理拦截 · 未过全功能验收机器人禁止装机部署】执行 ${liveInstall.kind} (${liveInstall.detail || ''}) 前必须先通过 \`--run-verified --scope full-accept${platArg}\` 跑通本项目全功能验收机器人（${tgt.suites.join(' / ')}）并取得 100% 全绿（当前状态: ${fullProof.reason}）！`,
            };
          }
        }
      }
      const hasGitDrift = Boolean(fp.digest && state.baselineTreeDigest && fp.digest !== state.baselineTreeDigest);
      const liveFreshSince = Math.max(0, ...targetPlats.map((p) => getRequiredFreshSince(state, p)));
      const liveFreezeDeny = assertFreshFreezeVerifyPass(
        workspaceDir,
        state,
        profile,
        hasGitDrift,
        liveFreshSince,
        'LIVE_INSTALL_BEFORE_FREEZE_VERIFY',
        `执行 ${liveInstall.kind} 装机部署前必须先跑通`,
      );
      if (liveFreezeDeny) {
        if (stateDirty) saveGateState(statePath, state);
        return liveFreezeDeny;
      }
    }

    if (
      matchesProjectVerifyCommand(cmd, profile) ||
      commandMatchesFullAcceptSuite(cmd, suiteInfo.all) ||
      /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(cmd)
    ) {
      state.activeVerifyRun = { startedAt: Date.now(), cmd: cmd.slice(0, 200) };
      stateDirty = true;
    }
  }

  if (stateDirty) saveGateState(statePath, state);
  return { decision: 'allow' };
}

function recordWriterConversation(state, convId, payload = null, now = Date.now()) {
  if (!convId) return;
  const id = String(convId);
  if (payload && isSubagentFromTranscript(payload)) {
    state.knownSubagentConversationIds = [...new Set([...state.knownSubagentConversationIds, id])].slice(-60);
    return;
  }
  if (state.knownSubagentConversationIds.includes(id)) return;
  if (state.parentConversationId && id !== state.parentConversationId && hasActivePendingSubagent(state, now)) {
    state.knownSubagentConversationIds = [...new Set([...state.knownSubagentConversationIds, id])].slice(-60);
    return;
  }
  if (payload && isParentSessionFromTranscript(payload)) {
    state.parentConversationId = id;
    state.knownSubagentConversationIds = (state.knownSubagentConversationIds || []).filter((x) => x !== id);
  }
  if (!state.writerConversationIds.includes(id)) {
    state.writerConversationIds = [...state.writerConversationIds, id].slice(-20);
  }
}

function recordCodeMutation(state, files, now, convId, realPlatforms, payload = null) {
  if (!state.cycleStartAt) state.cycleStartAt = now;
  if (!state.firstCodeMutatedAt) state.firstCodeMutatedAt = now;
  state.codeMutatedAt = now;
  state.mutatedFiles = [...new Set([...(state.mutatedFiles || []), ...(files || [])])].slice(-80);
  state.freezePassedAt = 0;
  state.deliveryPassedAt = 0;
  state.anyTestPassedAt = 0;
  state.runtimeVerifyPassedAt = 0;
  state.runtimeVerifyPlatforms = {};
  state.stopBlockCount = 0;
  recordWriterConversation(state, convId, payload, now);
  for (const f of files || []) {
    for (const p of detectPlatformFromPath(f)) {
      if ((realPlatforms.length === 0 || realPlatforms.includes(p)) && !state.builtPlatforms.includes(p)) {
        state.builtPlatforms.push(p);
      }
    }
  }
}

export function evaluatePostToolGate(payload) {
  const toolName = getToolName(payload);
  const workspaceDir = resolveWorkspaceDir(payload);
  const args = getToolArgs(payload);
  const hasError = Boolean(payload?.error && String(payload.error).trim());

  const isWrite = WRITE_TOOL_NAMES.has(toolName);
  const isExec = EXEC_TOOL_NAMES.has(toolName);
  const isSubagent = SUBAGENT_TOOL_NAMES.has(toolName);
  const isManageTask = MANAGE_TASK_TOOL_NAMES.has(toolName);
  const isSendMessage = SEND_MESSAGE_TOOL_NAMES.has(toolName);
  const isWorkflowSwarm = WORKFLOW_SWARM_TOOL_NAMES.has(toolName);
  const isReadImageCandidate = READ_IMAGE_TOOL_NAMES.has(toolName);

  if (isReadImageCandidate) {
    if (hasError) return {};
    const rawReadPath = String(
      args?.Path ?? args?.path ?? args?.file_path ?? args?.AbsolutePath ?? args?.filePath ?? '',
    ).trim();
    if (!rawReadPath || !IMAGE_FILE_EXT_RE.test(rawReadPath)) return {};
    const absImg = isAbsolute(rawReadPath) ? resolve(rawReadPath) : resolve(workspaceDir, rawReadPath);
    if (!existsSync(absImg)) return {};
    let st = null;
    try {
      st = statSync(absImg);
    } catch {
      return {};
    }
    if (!st.isFile() || st.size <= 0 || st.size > MAX_INSPECT_IMAGE_BYTES) return {};
    const imgSha = sha256File(absImg);
    if (!imgSha) return {};
    const shaKey = imgSha.toLowerCase();
    const statePath = resolveWorkspaceStatePath(workspaceDir);
    const state = loadGateState(statePath, workspaceDir);
    const now = Date.now();
    const convId = getConversationId(payload);
    const bySubagent =
      isSubagentFromTranscript(payload) ||
      Boolean(
        payload?.isSubagent === true ||
        payload?.parentConversationId ||
        payload?.subagentName ||
        payload?.subagentType ||
        (convId && state.knownSubagentConversationIds?.includes(convId)),
      );
    const role =
      normalizeSubagentRole(payload?.subagentName || payload?.subagentType || payload?.agent_type || '') ||
      (convId && state.subagentRoleByConvId?.[convId]) ||
      (bySubagent ? 'subagent' : 'pstack-mode');
    const relImg = normalizeRelPosix(relative(workspaceDir, absImg));
    const storedPath = relImg && !relImg.startsWith('..') ? relImg : absImg;
    if (!state.visualInspections || typeof state.visualInspections !== 'object') {
      state.visualInspections = {};
    }
    const allowedInspectorRoles = new Set(['pstack-mode', 'pstack-qa-monkey', 'subagent', '']);
    const prevInsp = state.visualInspections[shaKey];
    const prevRole = String(prevInsp?.role || '').trim().toLowerCase();
    const nextRole = String(role || '').trim().toLowerCase();
    const keepPriorTrustedInspection =
      prevInsp && allowedInspectorRoles.has(prevRole) && !allowedInspectorRoles.has(nextRole);
    if (!keepPriorTrustedInspection) {
      state.visualInspections[shaKey] = {
        path: storedPath,
        sha256: shaKey,
        inspectedAt: now,
        bySubagent,
        role,
      };
    }
    const allEntries = Object.entries(state.visualInspections);
    if (allEntries.length > MAX_VISUAL_INSPECTIONS) {
      allEntries.sort((a, b) => Number(a[1]?.inspectedAt || 0) - Number(b[1]?.inspectedAt || 0));
      state.visualInspections = Object.fromEntries(allEntries.slice(-MAX_VISUAL_INSPECTIONS));
    }
    saveGateState(statePath, state);
    safeRecordCollab('visual-inspection', () => {
      appendCollabLog(workspaceDir, {
        from: role,
        to: 'all',
        badge: '👁️ 视觉目检',
        message: `已目检通过态截图 ${basename(absImg)} (sha256=${shaKey.slice(0, 12)})`,
        diff: '-',
        conclusion: 'OK',
        state,
      });
    });
    return {};
  }

  if (isSendMessage) {
    safeRecordCollab('send-message', () => {
      const msgState = loadGateState(resolveWorkspaceStatePath(workspaceDir), workspaceDir);
      const convId = getConversationId(payload);
      const isSub =
        isSubagentFromTranscript(payload) ||
        Boolean(convId && msgState.knownSubagentConversationIds?.includes(convId));
      let fromRole =
        normalizeSubagentRole(payload?.subagentName || payload?.subagentType || payload?.agent_type || '') ||
        (convId && msgState.subagentRoleByConvId?.[convId]) ||
        '';
      if (!fromRole) {
        if (isSub) {
          const nowTs = Date.now();
          const activePendingRoles = [
            ...new Set(
              (msgState.pendingSubagentCalls || [])
                .filter((p) => p?.role && nowTs - Number(p.startedAt || 0) <= PENDING_SUBAGENT_TTL_MS)
                .map((p) => p.role),
            ),
          ];
          fromRole = activePendingRoles.length === 1 ? activePendingRoles[0] : 'subagent';
        } else {
          fromRole = 'pstack-mode';
        }
      }
      const rawRecipient = String(args?.Recipient || args?.recipient || args?.to || 'peer').trim() || 'peer';
      const msgText = String(args?.Message || args?.message || args?.content || '').trim();
      const hasDiv = COLLAB_DIVERGENCE_RE.test(msgText);
      appendCollabLog(workspaceDir, {
        from: fromRole,
        to: rawRecipient,
        badge: hasError ? '❌ 发送失败' : hasDiv ? '⚠️ 含分歧/风险' : '💬 消息',
        message: msgText || `(${toolName})`,
        diff: hasError ? String(payload.error) : '-',
        conclusion: hasError ? 'ERROR' : hasDiv ? '已标分歧/风险' : '已送达',
        state: msgState,
      });
    });
    return {};
  }

  if (isWorkflowSwarm) {
    safeRecordCollab('workflow-swarm', () => {
      const title = String(args?.title || args?.name || args?.workflow || args?.action || toolName).trim() || toolName;
      const body = String(args?.brief || args?.Description || args?.description || args?.prompt || args?.task || '').trim();
      appendCollabLog(workspaceDir, {
        from: 'pstack-mode',
        to: toolName,
        badge: hasError ? '❌ 并发编排失败' : '🐝 并发编排',
        title,
        message: body && body !== title ? body : '',
        diff: hasError ? String(payload.error) : '-',
        conclusion: hasError ? 'FAILED' : 'OK',
      });
      appendDecisionTsv(workspaceDir, {
        agent: 'pstack-mode',
        task: title,
        decision: body && body !== title ? `执行并发编排: ${title} — ${body}` : `执行并发编排: ${title}`,
        verificationCmd: toolName,
        result: hasError ? 'FAILED' : 'OK',
      });
    });
    return {};
  }

  if (!isWrite && !isExec && !isSubagent && !isManageTask) {
    return {};
  }

  const statePath = resolveWorkspaceStatePath(workspaceDir);
  const state = loadGateState(statePath, workspaceDir);
  state.workspaceDir = workspaceDir;
  const now = Date.now();
  const fp = captureWorkspaceGitFingerprint(workspaceDir);
  let changed = false;

  if (!state.baselineTreeDigest && fp.digest) {
    state.baselineTreeDigest = fp.digest;
    state.baselineCapturedAt = now;
    changed = true;
  }

  const hadBgSuspend = (state.bgSuspend?.count || 0) > 0;
  state.bgSuspend = { count: 0, firstAt: 0, lastAt: 0, lastToolAt: now };
  if (hadBgSuspend) changed = true;

  if (isManageTask) {
    const action = String(args?.Action || args?.action || '').toLowerCase();
    if (action === 'kill') {
      invalidateByKill(state, now);
      changed = true;
      logGateEvent({ event: 'post-tool-kill-invalidate', toolName, workspaceDir, invalidatedAt: state.invalidatedAt });
    }
    if (changed) saveGateState(statePath, state);
    return {};
  }

  if (isSubagent) {
    const convId = getConversationId(payload);
    if (convId && !state.knownSubagentConversationIds.includes(convId)) {
      state.parentConversationId = convId;
    }
    const childIds = extractSubagentConversationIds(payload);
    if (childIds.length > 0) {
      state.knownSubagentConversationIds = [...new Set([...state.knownSubagentConversationIds, ...childIds])].slice(-60);
    }

    const role = extractSubagentRoleFromArgs(args);
    if (childIds.length > 0 && role) {
      upsertSubagentRoleMap(state, childIds.map((cid) => [cid, role]));
    }
    prunePendingSubagents(state, now);
    if (state.pendingSubagentCalls.length > 0) {
      const idx = role ? state.pendingSubagentCalls.findIndex((p) => p.role === role) : 0;
      state.pendingSubagentCalls.splice(idx >= 0 ? idx : 0, 1);
    }
    if (role) {
      if (!state.cycleStartAt) state.cycleStartAt = now;
      const entry = state.subagents[role] || createEmptySubagentEntry();
      if (hasSubagentResultError(payload)) {
        entry.lastErrorAt = now;
      } else {
        entry.lastOkAt = now;
        entry.count = (entry.count || 0) + 1;
        entry.lastTreeDigest = fp.digest || null;
        if (role === 'pstack-comment-sicko') {
          const curSubstantive = [...new Set([...(state.mutatedFiles || []), ...(fp.codeChangedFiles || [])])]
            .map((f) => String(f || '').replace(/\\/g, '/'))
            .filter(isSubstantiveCodePath)
            .sort();
          entry.mutatedFilesAtAudit = curSubstantive;
        }
      }
      state.subagents[role] = entry;
    }
    saveGateState(statePath, state);
    safeRecordCollab('subagent', () => {
      const targetRole =
        role ||
        String(args?.TypeName || args?.SubagentType || args?.subagent_type || args?.Role || args?.role || args?.agent || args?.name || 'subagent');
      const shortTitle = String(args?.Role || args?.TaskName || args?.Description || args?.description || '').trim();
      const promptText = String(args?.Prompt ?? args?.prompt ?? args?.Task ?? args?.task ?? '').trim();
      const subErr = hasSubagentResultError(payload) || hasError;
      appendCollabLog(workspaceDir, {
        from: 'pstack-mode',
        to: targetRole,
        badge: subErr ? '❌ 派单失败' : '📋 派单',
        title: shortTitle && shortTitle !== promptText ? shortTitle : '',
        message: promptText || shortTitle || toolName,
        diff: subErr ? String(payload?.error || '子智能体执行异常') : '-',
        conclusion: subErr ? 'FAILED' : 'OK',
        state,
      });
      appendDecisionTsv(workspaceDir, {
        agent: targetRole,
        task: shortTitle || promptText || toolName,
        decision: `子智能体执行 (${targetRole})`,
        verificationCmd: toolName,
        result: subErr ? 'FAILED' : 'OK',
      });
    });
    return {};
  }

  const profile = loadStudioProjectProfile(workspaceDir);
  const realPlatforms = detectProjectRealPlatforms(workspaceDir, profile);
  const convId = getConversationId(payload);

  if (isWrite && !hasError) {
    const edited = extractEditedPaths(args, workspaceDir);
    const substantive = edited.map((e) => e.rel).filter(isSubstantiveCodePath);
    if (substantive.length > 0) {
      recordCodeMutation(state, substantive, now, convId, realPlatforms, payload);
      saveGateState(statePath, state);
      return {};
    }
    if (changed) saveGateState(statePath, state);
    return {};
  }

  if (isExec) {
    const cmds = getCommandList(args);
    if (cmds.length === 0) {
      if (changed) saveGateState(statePath, state);
      return {};
    }
    const cmd = cmds.join(' ; ');
    const suiteInfo = discoverFullAcceptSuitesByPlatform(workspaceDir, profile);

    if (KILL_CMD_RE.test(cmd) && (state.activeVerifyRun !== null || TEST_RUNNER_KILL_TARGET_RE.test(cmd))) {
      invalidateByKill(state, now);
      changed = true;
      logGateEvent({ event: 'post-tool-shell-kill-invalidate', workspaceDir, invalidatedAt: state.invalidatedAt });
    }

    if (
      state.activeVerifyRun &&
      (matchesProjectVerifyCommand(cmd, profile) ||
        commandMatchesFullAcceptSuite(cmd, suiteInfo.all) ||
        /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(cmd))
    ) {
      state.activeVerifyRun = null;
      changed = true;
    }

    if (fp.digest && state.baselineTreeDigest && fp.digest !== state.baselineTreeDigest) {
      const prevDigest = state.lastObservedTreeDigest || state.baselineTreeDigest;
      if (fp.digest !== prevDigest) {
        changed = true;
        state.lastObservedTreeDigest = fp.digest;
        recordCodeMutation(state, fp.codeChangedFiles || [], now, convId, realPlatforms, payload);
      }
    }

    if (/studio-engine\.mjs/i.test(cmd)) {
      changed = true;
      if (/\bintake\b/i.test(cmd) && !hasError) {
        if (!state.cycleStartAt) state.cycleStartAt = now;
        state.intakeAt = now;
        const c = findLatestTaskContract(workspaceDir);
        if (c?.contract?.taskId) state.lastTaskId = c.contract.taskId;
      }
      if (/\bfreeze-and-verify\b/i.test(cmd)) {
        if (hasError) {
          state.freezePassedAt = 0;
          state.lastTestFailed = true;
          state.lastTestFailureReason = String(payload.error).slice(0, 200);
        } else {
          state.freezePassedAt = now;
          state.anyTestPassedAt = now;
          state.lastTestFailed = false;
          state.lastTestFailureReason = null;
          state.stopBlockCount = 0;
        }
      }
      if (/\b(?:verify-delivery|auto-cycle)\b/i.test(cmd)) {
        if (hasError) {
          state.deliveryPassedAt = 0;
        } else {
          state.deliveryPassedAt = now;
          state.stopBlockCount = 0;
        }
      }
    }

    const buildCls = classifyBuildOrReleaseCommand(cmd, profile);
    if (buildCls.kind !== 'none' && !hasError) {
      changed = true;
      if (!state.cycleStartAt) state.cycleStartAt = now;
      recordWriterConversation(state, convId, payload, now);
      const validPlats = buildCls.platforms.filter((p) => realPlatforms.length === 0 || realPlatforms.includes(p));

      let allApproved = false;
      if (buildCls.kind === 'formal_release') {
        const relPlats = resolveFormalReleaseTargetPlatforms(buildCls, workspaceDir, profile, state, fp, realPlatforms);
        const readiness = resolveProjectRobotReadiness(workspaceDir, profile, relPlats, realPlatforms);
        if (readiness.status === 'READY' && readiness.targets.length > 0) {
          allApproved = readiness.targets.every((t) => {
            const platFreshSince = getRequiredFreshSince(state, t.platform || t.key);
            return inspectValidRuntimeProofOnDisk(workspaceDir, t.key, platFreshSince, fp.digest, state.invalidatedAt || 0).ok;
          });
        }
      }

      if (allApproved) {
        state.lastFormalReleaseAt = now;
        state.formalReleaseTreeDigest = fp.digest || null;
      } else {
        state.lastCandidateBuildAt = now;
        state.lastBuildAt = now;
        if (!state.lastCandidateBuildAtByPlatform || typeof state.lastCandidateBuildAtByPlatform !== 'object') {
          state.lastCandidateBuildAtByPlatform = {};
        }
        for (const p of validPlats) {
          if (!state.builtPlatforms.includes(p)) state.builtPlatforms.push(p);
          state.lastCandidateBuildAtByPlatform[p] = now;
          delete state.runtimeVerifyPlatforms[p];
        }
        if (validPlats.length === 0) {
          state.lastUnscopedCandidateBuildAt = now;
          state.runtimeVerifyPassedAt = 0;
          state.runtimeVerifyPlatforms = {};
        }
      }
      state.stopBlockCount = 0;
    }

    if (isDesktopDeliveryCommand(cmd) && !hasError) {
      changed = true;
      if (!state.cycleStartAt) state.cycleStartAt = now;
      state.deliveredToDesktopAt = now;
      state.deliveredTargets = [...new Set([...(state.deliveredTargets || []), cmd.slice(0, 512)])].slice(-10);
      recordWriterConversation(state, convId, payload, now);
    }

    if (isLiveInstallOrDeployCommand(cmd, workspaceDir).hit && !hasError) {
      changed = true;
      if (!state.cycleStartAt) state.cycleStartAt = now;
      state.lastLiveInstallAt = now;
      recordWriterConversation(state, convId, payload, now);
    }

    if (matchesProjectVerifyCommand(cmd, profile)) {
      changed = true;
      const explicitPlatMatch = cmd.match(/--platform(?:=|\s+)["']?([a-z0-9_-]+)["']?/i);
      const explicitPlats = explicitPlatMatch
        ? [normalizeEvidencePlatformToken(explicitPlatMatch[1])].filter(Boolean)
        : [];
      const targetPlats = explicitPlats.length > 0 ? explicitPlats : detectPlatformFromText(cmd);
      const explicitOutputPaths = extractExplicitOutputPathsFromCommand(workspaceDir, cmd);
      const evidenceFail = checkRecentEvidenceFailure(workspaceDir, now - 60000, {
        coveredPlatforms: targetPlats,
        explicitOutputPaths,
      });
      if (hasError || evidenceFail) {
        state.lastRuntimeVerifyFailed = true;
        state.lastRuntimeVerifyFailure = evidenceFail || String(payload.error || 'EXIT_NON_ZERO').slice(0, 200);
        state.runtimeVerifyPassedAt = 0;
        for (const p of targetPlats) delete state.runtimeVerifyPlatforms[p];
      } else {
        const checkPlats = targetPlats.length > 0 ? targetPlats : ['runtime'];
        for (const plat of checkPlats) {
          const freshSince = getRequiredFreshSince(state, plat);
          const proof = inspectValidRuntimeProofOnDisk(workspaceDir, plat, freshSince, fp.digest, state.invalidatedAt || 0);
          if (proof.ok) {
            state.lastRuntimeVerifyFailed = false;
            state.lastRuntimeVerifyFailure = null;
            state.runtimeVerifyPassedAt = now;
            state.anyTestPassedAt = now;
            state.lastTestFailed = false;
            state.runtimeVerifyPlatforms[plat] = { at: now, source: proof.source, path: proof.path };
            state.stopBlockCount = 0;
          }
        }
      }
    } else if (GENERIC_TEST_CMD_RE.test(cmd) && !WEAK_NON_VERIFY_RE.test(cmd)) {
      changed = true;
      if (hasError) {
        state.lastTestFailed = true;
        state.lastTestFailureReason = String(payload.error || 'TEST_FAILED').slice(0, 200);
      } else {
        state.anyTestPassedAt = now;
        state.lastTestFailed = false;
        state.lastTestFailureReason = null;
      }
    }

    if (changed) saveGateState(statePath, state);

    safeRecordCollab('exec', () => {
      const isLogDecisionCmd = /\blog-decision\.mjs\b/i.test(cmd);
      const isRunVerifiedCmd = /studio-delivery-gate-hook\.mjs[^\r\n]*--run-verified/i.test(cmd);
      if (!isLogDecisionCmd && !isRunVerifiedCmd) {
        const engineMatch = /studio-engine\.mjs/i.test(cmd) ? cmd.match(STUDIO_ENGINE_CORE_SUBCMD_RE) : null;
        if (engineMatch) {
          const subcmd = engineMatch[1].toLowerCase();
          const subcmdLabel = ENGINE_SUBCMD_LABELS[subcmd] || subcmd;
          appendCollabLog(workspaceDir, {
            from: 'pstack-mode',
            to: 'studio-engine.mjs',
            badge: hasError ? '❌ 治理门禁失败' : '⚙️ 治理引擎',
            title: `治理引擎 ${subcmd}（${subcmdLabel}）`,
            message: cmd,
            diff: hasError ? String(payload.error) : '-',
            conclusion: hasError ? 'FAILED' : 'OK',
          });
          appendDecisionTsv(workspaceDir, {
            agent: 'studio-engine.mjs',
            task: subcmd,
            decision: `执行治理引擎 ${subcmd}（${subcmdLabel}）`,
            verificationCmd: cmd,
            result: hasError ? 'FAILED' : 'OK',
          });
        } else {
          const isProjectVerify = matchesProjectVerifyCommand(cmd, profile);
          const isGenericTest = !isProjectVerify && GENERIC_TEST_CMD_RE.test(cmd) && !isWeakExecCommand(cmd);
          if (isProjectVerify || isGenericTest) {
            const failed = hasError || (isProjectVerify && state.lastRuntimeVerifyFailed);
            appendDecisionTsv(workspaceDir, {
              agent: isProjectVerify ? 'pstack-qa-monkey' : 'pstack-builder',
              task: isProjectVerify ? 'project-verify' : 'automated-test',
              decision: isProjectVerify ? '执行项目验证命令' : '执行自动化测试',
              verificationCmd: cmd,
              result: failed ? 'FAILED' : 'PASS',
            });
            if (isProjectVerify || failed) {
              appendCollabLog(workspaceDir, {
                from: isProjectVerify ? 'pstack-qa-monkey' : 'pstack-builder',
                to: 'pstack-mode',
                badge: failed ? '❌ 验证失败' : '✅ 验证通过',
                title: isProjectVerify ? '项目验证' : '自动化测试',
                message: cmd,
                diff: failed ? String(payload.error || state.lastRuntimeVerifyFailure || 'EXIT_NON_ZERO') : '-',
                conclusion: failed ? 'FAILED' : 'PASS',
              });
            }
          }
        }
      }
    });
  }

  return {};
}

function applyStopBlockWithCircuitBreaker(state, statePath, workspaceDir, fp, blockers, buildReason, cbContext = null) {
  const fpKey = blockers.join('|');
  if (state.lastStopBlockFingerprint === fpKey) {
    state.stopBlockCount = (state.stopBlockCount || 0) + 1;
  } else {
    state.lastStopBlockFingerprint = fpKey;
    state.stopBlockCount = 1;
  }

  if (state.stopBlockCount > MAX_CONSECUTIVE_STOP_BLOCKS) {
    const now = Date.now();
    const requiredPlatforms = Array.isArray(cbContext?.requiredPlatforms) ? [...new Set(cbContext.requiredPlatforms)] : [];
    const failedPlatforms = Array.isArray(cbContext?.failedPlatforms) ? [...new Set(cbContext.failedPlatforms)] : [];
    const passedPlatforms = Array.isArray(cbContext?.passedPlatforms) ? [...new Set(cbContext.passedPlatforms)] : [];
    const pendingPlatforms = Array.isArray(cbContext?.pendingPlatforms) ? [...new Set(cbContext.pendingPlatforms)] : [];
    const blockingReasons =
      Array.isArray(cbContext?.blockingReasons) && cbContext.blockingReasons.length > 0
        ? cbContext.blockingReasons.slice(0, 8)
        : blockers.slice(0, 8);

    state.circuitBreaker = {
      tripped: true,
      trippedAt: now,
      totalTrips: (state.circuitBreaker?.totalTrips || 0) + 1,
      unresolvedBlockers: blockers.slice(0, 8),
      requiredPlatforms,
      failedPlatforms,
      passedPlatforms,
      pendingPlatforms,
      blockingReasons,
      treeDigest: fp?.digest || null,
    };
    state.stopBlockCount = 0;
    state.lastStopBlockFingerprint = null;
    if (statePath) saveGateState(statePath, state);

    const cbDoc = {
      schema: 2,
      ok: false,
      tripped: true,
      trippedAtMs: now,
      trippedAt: new Date(now).toISOString(),
      totalTrips: state.circuitBreaker.totalTrips,
      treeDigest: fp?.digest || null,
      requiredPlatforms,
      failedPlatforms,
      passedPlatforms,
      pendingPlatforms,
      blockingReasons,
      unresolvedBlockers: blockers.slice(0, 8),
    };
    cbDoc.integritySig = signReceiptPayload(cbDoc);
    try {
      mkdirSync(join(workspaceDir, '.audit'), { recursive: true });
      writeFileSync(join(workspaceDir, '.audit', 'gate-circuit-breaker.json'), JSON.stringify(cbDoc, null, 2) + '\n', 'utf8');
    } catch (err) {
      logGateEvent({
        event: 'circuit-breaker-io-error',
        action: 'write',
        workspaceDir,
        error: err instanceof Error ? err.message : String(err),
      });
    }

    logGateEvent({ event: 'stop-circuit-breaker-tripped', workspaceDir, totalTrips: state.circuitBreaker.totalTrips, blockersCount: blockers.length });
    appendCollabLog(workspaceDir, {
      from: 'studio-delivery-gate',
      to: 'pstack-mode',
      badge: `🔥 触发熔断 (#${state.circuitBreaker.totalTrips})`,
      title: `Stop 终审触发熔断 (#${state.circuitBreaker.totalTrips})`,
      message: blockers.slice(0, 5).map((b, i) => `- ${i + 1}. ${b}`).join('\n'),
      diff: '-',
      conclusion: 'CIRCUIT_BREAKER_TRIPPED',
    });
    appendDecisionTsv(workspaceDir, {
      agent: 'studio-delivery-gate',
      task: 'stop-gate',
      decision: `Stop 终审熔断 (${blockers.length} 项阻塞)`,
      verificationCmd: 'Stop',
      result: 'CIRCUIT_BREAKER_TRIPPED',
    });
    return {};
  }

  if (statePath) saveGateState(statePath, state);

  logGateEvent({
    event: 'stop-block',
    workspaceDir,
    blockCount: state.stopBlockCount,
    blockersCount: blockers.length,
  });
  appendCollabLog(workspaceDir, {
    from: 'studio-delivery-gate',
    to: 'pstack-mode',
    badge: `🛑 终审拦截 (${state.stopBlockCount}/${MAX_CONSECUTIVE_STOP_BLOCKS})`,
    title: `Stop 终审拦截 (${state.stopBlockCount}/${MAX_CONSECUTIVE_STOP_BLOCKS})`,
    message: blockers.slice(0, 5).map((b, i) => `- ${i + 1}. ${b}`).join('\n'),
    diff: '-',
    conclusion: 'BLOCKED',
  });
  appendDecisionTsv(workspaceDir, {
    agent: 'studio-delivery-gate',
    task: 'stop-gate',
    decision: `拦截未闭环交付 (${blockers.length} 项阻塞)`,
    verificationCmd: 'Stop',
    result: `BLOCKED_${state.stopBlockCount}`,
  });

  return {
    decision: 'continue',
    reason: buildReason(state.stopBlockCount),
  };
}

export function evaluateNonIdleStop(payload, state, workspaceDir, fp, statePath = null) {
  const now = Date.now();
  const msg = String(
    payload?.lastAssistantMessage || payload?.last_assistant_message || payload?.assistantMessage || payload?.finalResponse || '',
  );
  const requiredFreshSince = getRequiredFreshSince(state);

  if (PREMATURE_DELIVERY_CLAIM_RE.test(msg) && !WAIT_BG_DECLARE_RE.test(msg)) {
    const blocker = '【大师工坊物理停机拦截 · 严禁后台任务未完偷跑交货】检测到后台任务仍在运行（fullyIdle=false），但末条回复已宣称完工或可交付！请等待后台任务完成并核实真实结果后再交付。';
    return applyStopBlockWithCircuitBreaker(state, statePath, workspaceDir, fp, [blocker], () => blocker);
  }

  if ((state.deliveredToDesktopAt || 0) > 0) {
    const targetsBlob = (state.deliveredTargets || []).join(' ');
    const targetPlats = detectPlatformFromText(targetsBlob);
    const targetPlat = targetPlats.includes('android') && !targetPlats.includes('desktop') ? 'android' : 'desktop';
    const proof = inspectValidRuntimeProofOnDisk(workspaceDir, targetPlat, requiredFreshSince, fp?.digest || null, state.invalidatedAt || 0);
    if (!proof.ok) {
      const blocker = `【大师工坊物理停机拦截 · 未验桌面交付禁止挂起】检测到已向桌面投放 ${targetPlat} 产物但尚无新鲜真机回执（${proof.reason}），且后台任务未结束，严禁带未验产物挂起交货！`;
      return applyStopBlockWithCircuitBreaker(state, statePath, workspaceDir, fp, [blocker], () => blocker);
    }
  }

  const suspendCount = Number(state.bgSuspend?.count || 0);
  const firstAt = Number(state.bgSuspend?.firstAt || 0);
  const lastToolAt = Number(state.bgSuspend?.lastToolAt || 0);
  const timedOutIdle = firstAt > 0 && now - firstAt > MAX_BG_SUSPEND_IDLE_MS;

  if (suspendCount >= MAX_BG_SUSPEND_COUNT || timedOutIdle) {
    const blocker = `【大师工坊物理停机拦截 · 僵尸后台任务告警】后台任务挂起等待已达上限（连续挂起 ${suspendCount} 次${timedOutIdle ? '，且挂起总时长超过 15 分钟' : ''}），请立即检查并清理僵尸后台任务后继续闭环验收！`;
    return applyStopBlockWithCircuitBreaker(state, statePath, workspaceDir, fp, [blocker], () => blocker);
  }

  state.bgSuspend = {
    count: suspendCount + 1,
    firstAt: firstAt || now,
    lastAt: now,
    lastToolAt: lastToolAt || state.updatedAt || now,
  };
  if (statePath) saveGateState(statePath, state);
  logGateEvent({ event: 'stop-allow-bg-suspend', workspaceDir, suspendCount: state.bgSuspend.count });
  return {};
}

export function evaluateStopGate(payload, opts = {}) {
  if (
    payload?.isSubagent === true ||
    Boolean(payload?.parentConversationId) ||
    Boolean(payload?.subagentName) ||
    Boolean(payload?.subagentType) ||
    Boolean(payload?.agent_id && payload?.agent_type)
  ) {
    return {};
  }

  if (isSubagentFromTranscript(payload)) {
    return {};
  }

  const terminationReason = String(payload?.terminationReason || 'NO_TOOL_CALL');
  if (terminationReason && terminationReason !== 'NO_TOOL_CALL') {
    return {};
  }

  const lastInput = String(payload?.lastUserInput || '').trim();
  if (/^\/(?:compact|clear|help|status|model|theme|plugin)\b/i.test(lastInput)) {
    return {};
  }

  const workspaceDir = resolveWorkspaceDir(payload);
  if (!isCodeProject(workspaceDir)) {
    return {};
  }

  const statePath = resolveWorkspaceStatePath(workspaceDir);
  const state = loadGateState(statePath, workspaceDir);
  const convId = getConversationId(payload);
  const isParentSession = isParentSessionFromTranscript(payload);

  if (isParentSession) {
    if (convId) {
      state.parentConversationId = convId;
      state.knownSubagentConversationIds = (state.knownSubagentConversationIds || []).filter((x) => x !== convId);
    }
  } else {
    if (convId && state.knownSubagentConversationIds.includes(convId)) {
      return {};
    }
    if (
      (state.parentConversationId &&
        convId &&
        convId !== state.parentConversationId &&
        !state.writerConversationIds.includes(convId)) ||
      (!state.parentConversationId &&
        state.writerConversationIds.length > 0 &&
        convId &&
        !state.writerConversationIds.includes(convId))
    ) {
      return {};
    }
  }

  const fp = captureWorkspaceGitFingerprint(workspaceDir);
  const hasGitCodeDrift = Boolean(
    fp.digest &&
    state.baselineTreeDigest &&
    fp.digest !== state.baselineTreeDigest &&
    (fp.codeChangedFiles || []).length > 0,
  );

  const hasWorkToVerify =
    (state.codeMutatedAt || 0) > 0 ||
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 ||
    (state.deliveredToDesktopAt || 0) > 0 ||
    (state.lastLiveInstallAt || 0) > 0 ||
    hasGitCodeDrift ||
    isCircuitBreakerTripped(workspaceDir, state);

  if (!hasWorkToVerify) {
    return {};
  }

  if (payload?.fullyIdle === false) {
    return evaluateNonIdleStop(payload, state, workspaceDir, fp, statePath);
  }

  const profile = loadStudioProjectProfile(workspaceDir);
  const latestCodeChangeAt = state.codeMutatedAt || 0;
  const requiredFreshSince = getRequiredFreshSince(state);
  const invalidatedAt = state.invalidatedAt || 0;
  const blockers = [];
  const contractInfo = profile ? findLatestTaskContract(workspaceDir) : null;

  if (profile) {
    if (!contractInfo) {
      blockers.push('【缺门禁 1 · 建单锁】项目已接入大师工坊，但未调用 `studio-engine.mjs intake` 建立本轮任务合同（.audit/contract-*.json）。');
    } else {
      const { auditDir, contract } = contractInfo;
      const taskId = contract.taskId;
      const passPath = join(auditDir, `verify-pass-${taskId}.json`);
      const latestPath = join(auditDir, `verify-latest-${taskId}.json`);
      const deliveryPath = join(auditDir, `delivery-qualified-${taskId}.json`);

      let passDoc = null;
      if (!existsSync(passPath)) {
        blockers.push(`【缺门禁 2 · 冻结验证锁】尚未运行 \`studio-engine.mjs freeze-and-verify\` 生成通过凭证（缺少 .audit/verify-pass-${taskId}.json）。`);
      } else {
        passDoc = safeJsonParse(readFileSync(passPath, 'utf8'), null);
        const passMtime = statSync(passPath).mtimeMs;
        const latestDoc = existsSync(latestPath) ? safeJsonParse(readFileSync(latestPath, 'utf8'), null) : null;
        if (!passDoc || passDoc.ok !== true || passDoc.invalidatedByLaterFailure) {
          blockers.push(`【缺门禁 2 · 冻结验证已失效】.audit/verify-pass-${taskId}.json 状态未通过或已被后续失败废止，必须重跑 \`freeze-and-verify\`。`);
        } else if (latestDoc && latestDoc.ok !== true) {
          blockers.push(`【缺门禁 2 · 最新验证为红灯】.audit/verify-latest-${taskId}.json 记录最新一次验证失败（${latestDoc.code || 'FAILED'}），禁止交付。`);
        } else if (latestCodeChangeAt > 0 && passMtime < latestCodeChangeAt - 1500) {
          blockers.push('【缺门禁 2 · 验后偷改代码】检测到在 `verify-pass` 生成之后又修改了业务源码，旧验证已过期，必须重新运行 `freeze-and-verify`。');
        }
      }

      if (!existsSync(deliveryPath)) {
        blockers.push(`【缺门禁 3 · 整单终审锁】尚未运行 \`studio-engine.mjs verify-delivery\` 签发整单合格单（缺少 .audit/delivery-qualified-${taskId}.json），严禁跳过治理引擎直接向老板交货！`);
      } else {
        const delivDoc = safeJsonParse(readFileSync(deliveryPath, 'utf8'), null);
        const delivMtime = statSync(deliveryPath).mtimeMs;
        if (!delivDoc || delivDoc.ok !== true) {
          blockers.push(`【缺门禁 3 · 整单终审未通过】.audit/delivery-qualified-${taskId}.json 无效，请重新运行 \`verify-delivery\`。`);
        } else if (Number(delivDoc.contractRevision || 1) !== Number(contract.revision || 1)) {
          blockers.push(`【缺门禁 3 · 修订号滞后】合同已升级至 rev${contract.revision}，但终审单仍停留在 rev${delivDoc.contractRevision || 1}，必须重新运行 \`verify-delivery\`。`);
        } else if (passDoc && delivDoc.manifestSha256 && passDoc.manifestSha256 && delivDoc.manifestSha256 !== passDoc.manifestSha256) {
          blockers.push('【缺门禁 3 · 指纹不匹配】终审单源码指纹与最新冻结验证不一致，必须重新运行 `verify-delivery`。');
        } else if (latestCodeChangeAt > 0 && delivMtime < latestCodeChangeAt - 1500) {
          blockers.push('【缺门禁 3 · 终审后又改了代码】检测到终审签发后又修改了业务源码，必须重跑 `freeze-and-verify` 与 `verify-delivery`。');
        }
      }
    }
  } else {
    if (state.lastTestFailed) {
      blockers.push(`【保底门禁 · 最新测试失败】最近一次测试/校验失败（${state.lastTestFailureReason || 'EXIT_NON_ZERO'}），严禁带红灯交货。`);
    } else if ((latestCodeChangeAt > 0 || hasGitCodeDrift) && (state.anyTestPassedAt || 0) < latestCodeChangeAt) {
      blockers.push('【保底门禁 · 改后未测】本轮修改了业务源码，但修改后尚未执行并通过任何自动化测试或校验命令。');
    }
  }

  const requiredPlats = computeRequiredPlatforms(workspaceDir, profile, state, fp, contractInfo?.contract || null);
  let latestPassAtByPlatform = {};
  const platProofResults = [];
  if (requiresRuntimeVerify(workspaceDir, profile, state, requiredPlats)) {
    const baseFreshSince = Math.max(state.codeMutatedAt || 0, state.invalidatedAt || 0);
    latestPassAtByPlatform = collectLatestPassAtByPlatform(
      workspaceDir,
      baseFreshSince,
      fp.digest,
      invalidatedAt,
    );
    const checkPlats = requiredPlats.length > 0 ? requiredPlats : ['runtime'];
    for (const plat of checkPlats) {
      const platFreshSince = getRequiredFreshSince(state, plat);
      const diskProof = inspectValidRuntimeProofOnDisk(workspaceDir, plat, platFreshSince, fp.digest, invalidatedAt);
      platProofResults.push({ plat, diskProof });
      if (diskProof.ok) {
        const passAt = Number(
          diskProof.doc?.verifiedAtMs ||
            (diskProof.path && existsSync(diskProof.path) ? statSync(diskProof.path).mtimeMs : 0),
        );
        if (passAt > 0) {
          const normP = normalizeEvidencePlatformToken(plat);
          if (normP) latestPassAtByPlatform[normP] = Math.max(latestPassAtByPlatform[normP] || 0, passAt);
          else latestPassAtByPlatform.runtime = Math.max(latestPassAtByPlatform.runtime || 0, passAt);
        }
      }
    }

    const recentEvFail = checkRecentEvidenceFailure(workspaceDir, Math.max(0, baseFreshSince - 5000), {
      coveredPlatforms: requiredPlats,
      latestPassAtByPlatform,
    });
    if (state.lastRuntimeVerifyFailed || recentEvFail) {
      blockers.push(
        `【缺门禁 4 · 真机探针失败未修复】检测到本轮真机/运行态验证失败（${recentEvFail || state.lastRuntimeVerifyFailure || 'EXIT_NON_ZERO'}），严禁装作没看见直接交货！`,
      );
    }

    for (const { plat, diskProof } of platProofResults) {
      if (!diskProof.ok) {
        blockers.push(
          `【缺门禁 4/5 · 缺受影响端 (${plat}) 真实可信真机回执】本轮最终改码/构建后尚未拿到 ${plat} 端有效真机通过凭证（原因: ${diskProof.reason}）。请使用 \`node "${join(GEMINI_CONFIG_DIR, 'tools', 'studio-delivery-gate-hook.mjs')}" --run-verified --platform ${plat} --project "${workspaceDir}" [--artifact "<最终产物路径>"] -- <真实探针命令>\` 跑通全集真机实测并自动签发防伪回执！`,
        );
      }
    }
  }

  const realPlatforms = detectProjectRealPlatforms(workspaceDir, profile);
  const robotReadiness = resolveProjectRobotReadiness(workspaceDir, profile, requiredPlats, realPlatforms);
  const hasBuildOrDelivery =
    (state.lastCandidateBuildAt || state.lastBuildAt || 0) > 0 ||
    (state.lastFormalReleaseAt || 0) > 0 ||
    (state.deliveredToDesktopAt || 0) > 0 ||
    (state.lastLiveInstallAt || 0) > 0;
  const mustHaveRobot =
    hasBuildOrDelivery ||
    realPlatforms.length > 0 ||
    robotReadiness.invalidEntries.length > 0 ||
    robotReadiness.validEntries.length > 0;

  const robotProofResults = [];
  if (mustHaveRobot && robotReadiness.status === 'MISSING_ROBOT') {
    blockers.push(
      `【缺门禁 6 · MISSING_FULL_ACCEPT_ROBOT】${robotReadiness.reason}！严禁在缺少有效全功能检测机器人的情况下交付应用/发布版本。请先建设 L1/L2/L3 三层全自动检测机器人并登记至 .agents/studio-project.json（commands.robot / commands.fullAccept），再通过 \`--run-verified --scope full-accept\` 跑通 100% 全绿！`,
    );
  } else if (robotReadiness.status === 'READY') {
    for (const tgt of robotReadiness.targets) {
      const tgtFreshSince = getRequiredFreshSince(state, tgt.platform || tgt.key);
      const fullProof = inspectValidRuntimeProofOnDisk(workspaceDir, tgt.key, tgtFreshSince, fp.digest, invalidatedAt);
      robotProofResults.push({ tgt, fullProof });
      if (!fullProof.ok) {
        const platArg = tgt.platform ? ` --platform ${tgt.platform}` : '';
        blockers.push(
          `【缺门禁 6 · 跳过项目全功能测试机器人】本项目已配置官方全功能自动验收套件（${tgt.suites.join(' / ')}），严禁只用局部小探针敷衍了事！必须使用 \`node "${join(GEMINI_CONFIG_DIR, 'tools', 'studio-delivery-gate-hook.mjs')}" --run-verified --scope full-accept${platArg} --project "${workspaceDir}" -- ${tgt.suites[0]}\` 完整跑通全功能机器人并达到 100% 全绿（原因: ${fullProof.reason}）！`,
        );
      }
    }
  }

  const cbStatus = readCircuitBreakerStatus(workspaceDir, state);
  if (cbStatus.tripped && (realPlatforms.length > 0 || robotReadiness.validEntries.length > 0 || cbStatus.corrupt)) {
    if (cbStatus.corrupt) {
      blockers.push(
        `【缺门禁 8 · 熔断文件损坏/篡改】.audit/gate-circuit-breaker.json 损坏或签名失效 (${cbStatus.corruptReason || 'CORRUPT'})，必须先排查并重跑全功能验收机器人通过 Stop 终审。`,
      );
    } else {
      const trippedAt = cbStatus.trippedAtMs || 0;
      const cbTargets =
        robotReadiness.targets.length > 0
          ? robotReadiness.targets
          : [{ key: 'full-accept', suites: robotReadiness.validEntries, platform: null }];
      const hasPostTripAuditedFullAccept =
        robotReadiness.status === 'READY' &&
        cbTargets.every((tgt) => {
          const tgtFreshSince = getRequiredFreshSince(state, tgt.platform || tgt.key);
          const proof = inspectValidRuntimeProofOnDisk(workspaceDir, tgt.key, tgtFreshSince, fp.digest, invalidatedAt);
          return isPostTripAuditedReceipt(proof, trippedAt);
        });
      if (!hasPostTripAuditedFullAccept) {
        blockers.push(
          '【缺门禁 8 · 熔断防洗白锁】触发熔断后严禁用旧回执、空转或单测假回执洗白解除！必须先在熔断之后重新通过 `--run-verified --scope full-accept` 跑通全功能检测机器人并生成经 `audit-qa-report` 0 违规通过的 schema:5 新鲜回执，方可解除熔断。',
        );
      }
    }
  }

  syncSubagentsFromTranscript(state, payload, fp);

  const sep = evaluateSeparationOfPowers(workspaceDir, state, fp, profile, { host: opts.host || 'antigravity' });
  if (sep.blockers.length > 0) {
    blockers.push(...sep.blockers);
  }

  const visualInspectPolicy = String(profile?.visualInspectionPolicy || '').toLowerCase();
  const shouldCheckGate9 =
    SUBAGENT_CAPABLE_HOSTS.has(String(opts.host || 'antigravity').toLowerCase()) &&
    ['L2_SUBSTANTIVE_SINGLE', 'L3_MULTI_FILE', 'L4_CROSS_MODULE'].includes(sep.tier) &&
    visualInspectPolicy !== 'advisory';
  if (shouldCheckGate9) {
    const freshGuiProofs = [];
    const seenReceiptKeys = new Set();
    const collectGuiProof = (proof) => {
      if (
        !proof?.ok ||
        proof.source !== 'signed_receipt' ||
        proof.doc?.visualEvidence?.required !== true ||
        !Array.isArray(proof.doc?.visualEvidence?.images) ||
        proof.doc.visualEvidence.images.length === 0
      ) {
        return;
      }
      const key = normalizePathKey(proof.path || `${proof.doc?.platform}:${proof.doc?.verifiedAtMs}`);
      if (seenReceiptKeys.has(key)) return;
      seenReceiptKeys.add(key);
      freshGuiProofs.push(proof);
    };
    for (const r of platProofResults) collectGuiProof(r.diskProof);
    for (const r of robotProofResults) collectGuiProof(r.fullProof);

    const allowedInspectorRoles = new Set(['pstack-mode', 'pstack-qa-monkey', 'subagent', '']);
    const inspectionEntries = Object.values(state.visualInspections || {}).filter(
      (e) => e && typeof e === 'object' && typeof e.sha256 === 'string',
    );
    for (const proof of freshGuiProofs) {
      const images = proof.doc.visualEvidence.images;
      const imageShas = new Set(
        images.map((img) => String(img?.sha256 || '').trim().toLowerCase()).filter((s) => /^[0-9a-f]{64}$/.test(s)),
      );
      if (imageShas.size === 0) continue;
      const trackA = inspectionEntries.some((entry) => {
        const entryRole = String(entry.role || '').trim().toLowerCase();
        if (!allowedInspectorRoles.has(entryRole)) return false;
        return (
          imageShas.has(entry.sha256.toLowerCase()) &&
          Number(entry.inspectedAt || 0) >= requiredFreshSince - 1500 &&
          Number(entry.inspectedAt || 0) > invalidatedAt
        );
      });
      if (!trackA) {
        const samplePaths = images
          .slice(0, 3)
          .map((img) => img.path || img.absPath)
          .filter(Boolean)
          .join(', ');
        blockers.push(
          `【缺门禁 9 · GUI_VISUAL_INSPECTION_MISSING】已产出通过态真屏截图但尚未完成视觉目检！请由研发总管或 pstack-qa-monkey 调用 read_file 亲自目检至少 1 张本次通过态截图（${samplePaths}）确认无乱码、无黑/白屏、无错位后再交差！`,
        );
      }
    }
  }

  if (blockers.length === 0) {
    state.stopBlockCount = 0;
    state.lastStopBlockFingerprint = null;
    if (fp.digest) state.baselineTreeDigest = fp.digest;
    state.cycleStartAt = 0;
    state.firstCodeMutatedAt = 0;
    state.codeMutatedAt = 0;
    state.mutatedFiles = [];
    state.lastCandidateBuildAt = 0;
    state.lastCandidateBuildAtByPlatform = {};
    state.lastUnscopedCandidateBuildAt = 0;
    state.lastBuildAt = 0;
    state.lastFormalReleaseAt = 0;
    state.formalReleaseTreeDigest = null;
    state.deliveredToDesktopAt = 0;
    state.deliveredTargets = [];
    state.lastLiveInstallAt = 0;
    state.builtPlatforms = [];
    state.invalidatedAt = 0;
    state.activeVerifyRun = null;
    state.pendingSubagentCalls = [];
    state.lastGreenClearedAt = Date.now();
    state.bgSuspend = { count: 0, firstAt: 0, lastAt: 0, lastToolAt: 0 };
    for (const role of CANONICAL_SUBAGENT_ROLES) {
      const prevCount = state.subagents[role]?.count || 0;
      state.subagents[role] = { ...createEmptySubagentEntry(), count: prevCount };
    }
    state.circuitBreaker = {
      tripped: false,
      trippedAt: 0,
      totalTrips: state.circuitBreaker?.totalTrips || 0,
      unresolvedBlockers: [],
      requiredPlatforms: [],
      failedPlatforms: [],
      passedPlatforms: [],
      pendingPlatforms: [],
      blockingReasons: [],
      treeDigest: null,
    };
    const cbPath = join(workspaceDir, '.audit', 'gate-circuit-breaker.json');
    if (existsSync(cbPath)) {
      try {
        rmSync(cbPath, { force: true });
      } catch (err) {
        logGateEvent({
          event: 'circuit-breaker-io-error',
          action: 'remove',
          workspaceDir,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
    saveGateState(statePath, state);
    return {};
  }

  const latestCpPath = join(workspaceDir, '.audit', 'checkpoints', 'latest.json');
  if (
    existsSync(latestCpPath) &&
    (state.deliveredToDesktopAt || 0) === 0 &&
    !state.lastRuntimeVerifyFailed
  ) {
    const cp = safeJsonParse(readFileSync(latestCpPath, 'utf8'), null);
    if (cp && cp.blockedByHuman === true && statSync(latestCpPath).mtimeMs >= requiredFreshSince - 1500) {
      logGateEvent({ event: 'stop-allow-checkpoint-human-block', workspaceDir, blockersCount: blockers.length });
      return {};
    }
  }

  const cbEffectivePlats = [
    ...new Set(
      (requiredPlats.length > 0 ? requiredPlats : realPlatforms).filter((p) =>
        ['desktop', 'android', 'web', 'server'].includes(p),
      ),
    ),
  ];
  const cbFailedPlats = [];
  const cbPassedPlats = [];
  const cbPendingPlats = [];
  const proofMap = new Map(platProofResults.map((r) => [r.plat, r.diskProof]));
  const EXPLICIT_FAIL_REASON_RE =
    /^(?:RECEIPT_FAILED|SIGNATURE_INVALID|INVALID_UNIT_TEST_COMMAND|QA_REPORT_|ANDROID_RUNTIME_EVIDENCE_MISSING|ARTIFACT_SHA_DRIFT|GUI_RECEIPT_LEGACY_SCHEMA_FORBIDDEN|GUI_VISUAL_EVIDENCE_MISSING|GUI_SCREENSHOT_MISSING_OR_TAMPERED|GUI_CONTENT_INTEGRITY_MISSING)/;

  for (const plat of cbEffectivePlats) {
    const runtimeProof =
      proofMap.get(plat) || inspectValidRuntimeProofOnDisk(workspaceDir, plat, requiredFreshSince, fp.digest, invalidatedAt);
    const platTargets = robotReadiness.targets.filter((t) => t.platform === plat || t.platform === null);
    const targetProofs = platTargets.map((t) =>
      inspectValidRuntimeProofOnDisk(workspaceDir, t.key, requiredFreshSince, fp.digest, invalidatedAt),
    );
    const evFail = checkRecentEvidenceFailure(workspaceDir, Math.max(0, requiredFreshSince - 5000), {
      coveredPlatforms: [plat],
      latestPassAtByPlatform,
    });
    const missingRobotForPlat =
      robotReadiness.status === 'MISSING_ROBOT' &&
      (robotReadiness.missingPlatforms.includes(plat) || robotReadiness.missingPlatforms.includes('all'));
    const explicitReceiptFail =
      (!runtimeProof.ok && EXPLICIT_FAIL_REASON_RE.test(String(runtimeProof.reason || ''))) ||
      targetProofs.some((tp) => !tp.ok && EXPLICIT_FAIL_REASON_RE.test(String(tp.reason || '')));
    const postTripOk = (proof) =>
      cbStatus.tripped ? isPostTripAuditedReceipt(proof, cbStatus.trippedAtMs) : proof.ok === true;

    if (evFail || missingRobotForPlat || explicitReceiptFail) {
      cbFailedPlats.push(plat);
    } else if (runtimeProof.ok && (targetProofs.length === 0 || targetProofs.every(postTripOk))) {
      cbPassedPlats.push(plat);
    } else {
      cbPendingPlats.push(plat);
    }
  }

  return applyStopBlockWithCircuitBreaker(
    state,
    statePath,
    workspaceDir,
    fp,
    blockers,
    (count) =>
      [
        `【大师工坊物理停机拦截（第 ${count}/${MAX_CONSECUTIVE_STOP_BLOCKS} 次）· 严禁绕过插件交付未验半成品】`,
        '检测到本轮修改了源码或产出了构建/桌面测试版，但以下物理硬门禁未过关：',
        ...blockers.map((b, i) => `${i + 1}. ${b}`),
        '',
        '你已被系统物理打回执行循环，禁止现在向老板报 OK 或交付测试版！请立即逐项补齐：',
        '- 严禁「挑软柿子测」，必须覆盖冷态全集、异常边界、非黑屏渲染与零报错；',
        '- 真机探针严禁后台启动就当通过，必须经 `--run-verified` 同步跑完零错误并落盘防伪回执；',
        '- L2+ 改动必须实名派单对应专家岗独立审查/质检，严禁总管身兼多岗自审自验；',
        '- 全绿后再跑通 `studio-engine.mjs freeze-and-verify` 与 `studio-engine.mjs verify-delivery` 拿到正式合格单方可结束。',
      ].join('\n'),
    {
      requiredPlatforms: cbEffectivePlats,
      failedPlatforms: cbFailedPlats,
      passedPlatforms: cbPassedPlats,
      pendingPlatforms: cbPendingPlats,
      blockingReasons: blockers.slice(0, 8),
    },
  );
}

function findEngineInKitAncestors(startDir) {
  let cur = resolve(startDir);
  for (let depth = 0; depth < 6; depth++) {
    try {
      const entries = readdirSync(cur, { withFileTypes: true })
        .filter((e) => e.isDirectory() && /^01-核心毕业插件-/i.test(e.name))
        .sort((a, b) => b.name.localeCompare(a.name));
      for (const ent of entries) {
        const cand = join(cur, ent.name, 'mengren-master-studio', 'skills', 'pstack-mode', 'scripts', 'studio-engine.mjs');
        if (existsSync(cand)) return cand;
      }
    } catch {}
    const parent = dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return null;
}

export function resolveStudioEngineScriptPath(root = '') {
  const fromEnv = String(process.env.STUDIO_ENGINE_SCRIPT || '').trim();
  if (fromEnv && existsSync(fromEnv)) return resolve(fromEnv);

  const globalInstalled = join(
    GEMINI_CONFIG_DIR,
    'plugins',
    'mengren-master-studio',
    'skills',
    'pstack-mode',
    'scripts',
    'studio-engine.mjs',
  );
  if (IS_GEMINI_TOOLS_DIR) {
    if (existsSync(globalInstalled)) return globalInstalled;
    const fromToolsAnc = findEngineInKitAncestors(THIS_DIR);
    if (fromToolsAnc) return fromToolsAnc;
    if (root) {
      const fromRootAnc = findEngineInKitAncestors(root);
      if (fromRootAnc) return fromRootAnc;
    }
    return null;
  }

  const fromRepo = findEngineInKitAncestors(THIS_DIR);
  if (fromRepo) return fromRepo;
  if (existsSync(globalInstalled)) return globalInstalled;
  if (root) {
    const fromRootAnc = findEngineInKitAncestors(root);
    if (fromRootAnc) return fromRootAnc;
  }
  return null;
}

function snapshotAuditJsonFiles(root, extraPaths = []) {
  const snap = new Map();
  const recordFile = (full) => {
    try {
      if (!existsSync(full)) return;
      const lst = lstatSync(full);
      if (lst.isSymbolicLink() || !lst.isFile() || lst.size >= 2 * 1024 * 1024) return;
      snap.set(normalizePathKey(full), { abs: full, mtimeMs: lst.mtimeMs, size: lst.size, sha: sha256File(full) });
    } catch {}
  };
  for (const dir of [join(root, '.audit'), join(root, '.audit', 'evidence')]) {
    if (!existsSync(dir)) continue;
    let names = [];
    try {
      names = readdirSync(dir).filter((f) => f.endsWith('.json') && !INTERNAL_AUDIT_LEDGER_FILE_RE.test(f));
    } catch {
      continue;
    }
    for (const f of names) recordFile(join(dir, f));
  }
  for (const rawPath of Array.isArray(extraPaths) ? extraPaths : []) {
    const cleaned = String(rawPath || '').trim().replace(/^["']|["']$/g, '');
    if (!cleaned || !/\.json$/i.test(cleaned)) continue;
    const abs = isAbsolute(cleaned) ? resolve(cleaned) : resolve(root, cleaned);
    recordFile(abs);
  }
  return snap;
}

function collectRunQaReportPaths(root, beforeSnap, startedAt, explicitReports, explicitOutputPaths, combinedOut, coveredPlatforms) {
  const collected = [];
  const seen = new Set();
  const pushIfFreshFile = (rawPath) => {
    const cleaned = String(rawPath || '').trim().replace(/^["']|["']$/g, '');
    if (!cleaned || !/\.json$/i.test(cleaned)) return;
    const abs = isAbsolute(cleaned) ? resolve(cleaned) : resolve(root, cleaned);
    if (INTERNAL_AUDIT_LEDGER_FILE_RE.test(basename(abs))) return;
    if (!existsSync(abs)) return;
    let st;
    try {
      st = lstatSync(abs);
      if (st.isSymbolicLink() || !st.isFile() || st.size >= 2 * 1024 * 1024) return;
    } catch {
      return;
    }
    const key = normalizePathKey(abs);
    if (st.mtimeMs < startedAt - 1000) return;
    const prev = beforeSnap.get(key);
    if (prev) {
      const curSha = sha256File(abs);
      const changed = prev.mtimeMs !== st.mtimeMs || prev.size !== st.size || prev.sha !== curSha;
      if (!changed) return;
    }
    if (!seen.has(key)) {
      seen.add(key);
      collected.push(abs);
    }
  };

  for (const p of Array.isArray(explicitReports) ? explicitReports : []) pushIfFreshFile(p);
  for (const p of Array.isArray(explicitOutputPaths) ? explicitOutputPaths : []) pushIfFreshFile(p);

  for (const line of String(combinedOut || '').split(/\r?\n/)) {
    const m = line.match(/STUDIO_QA_REPORT\s*=\s*(.+)$/);
    if (m && m[1]) pushIfFreshFile(m[1].trim());
  }

  const targetPlatSet = new Set(
    (Array.isArray(coveredPlatforms) ? coveredPlatforms : [])
      .map((p) => normalizeEvidencePlatformToken(p))
      .filter(Boolean),
  );
  const afterSnap = snapshotAuditJsonFiles(root);
  for (const [key, info] of afterSnap.entries()) {
    const prev = beforeSnap.get(key);
    const changed = !prev || prev.mtimeMs !== info.mtimeMs || prev.size !== info.size || prev.sha !== info.sha;
    if (!changed) continue;
    if (targetPlatSet.size > 0) {
      let raw = '';
      try {
        raw = readFileSync(info.abs, 'utf8');
      } catch {}
      const doc = safeJsonParse(raw, null);
      const evPlats = detectEvidenceFilePlatforms(basename(info.abs), doc, raw);
      if (evPlats.length > 0 && !evPlats.some((p) => targetPlatSet.has(p))) {
        continue;
      }
    }
    pushIfFreshFile(info.abs);
  }

  return collected;
}

function inspectReportForUnitTestForgery(reportPath, root, profile) {
  let doc = null;
  try {
    doc = safeJsonParse(readFileSync(reportPath, 'utf8'), null);
  } catch {
    return { ok: false, code: 'QA_REPORT_INVALID_JSON', message: `无法读取 QA 报告: ${basename(reportPath)}` };
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return { ok: false, code: 'QA_REPORT_INVALID_JSON', message: `QA 报告根节点不是对象: ${basename(reportPath)}` };
  }

  for (const field of ['kind', 'type', 'mode', 'runner', 'suiteType', 'testKind', 'verificationType']) {
    const val = typeof doc[field] === 'string' ? doc[field].trim() : '';
    if (val && UNIT_TEST_REPORT_KIND_RE.test(val)) {
      return {
        ok: false,
        code: 'UNIT_TEST_REPORT_REJECTED',
        message: `QA 报告 ${basename(reportPath)} 标识为纯单元测试 (${field}=${val})，禁止冒充真机/运行态验收报告`,
      };
    }
  }
  for (const field of ['command', 'runnerCommand', 'executedCommand']) {
    const val = typeof doc[field] === 'string' ? doc[field].trim() : '';
    if (val) {
      const cls = classifyVerifyCommand(val, [], root, profile);
      if (!cls.ok) {
        return {
          ok: false,
          code: 'UNIT_TEST_REPORT_REJECTED',
          message: `QA 报告 ${basename(reportPath)} 记录的底层命令为纯单测/受限命令 (${cls.code}): ${val}`,
        };
      }
    }
  }

  const hasStepsOrCases =
    (Array.isArray(doc.cases) && doc.cases.length > 0) ||
    (Array.isArray(doc.steps) && doc.steps.length > 0) ||
    (Array.isArray(doc.scenarios) && doc.scenarios.length > 0) ||
    (Array.isArray(doc.checks) && doc.checks.length > 0) ||
    (doc.metrics && typeof doc.metrics === 'object' && Object.keys(doc.metrics).length > 0) ||
    (typeof doc.passed === 'number' && doc.passed > 0);
  if (!hasStepsOrCases) {
    return {
      ok: false,
      code: 'QA_REPORT_EMPTY_EVIDENCE',
      message: `QA 报告 ${basename(reportPath)} 缺少逐过程 cases/steps/scenarios/metrics 结构化证据`,
    };
  }
  return { ok: true };
}

function collectDeclaredVisualInspectionShas(reportPaths) {
  const shas = new Set();
  for (const rp of Array.isArray(reportPaths) ? reportPaths : []) {
    try {
      const doc = safeJsonParse(readFileSync(rp, 'utf8'), null);
      const vi = doc?.visualInspection;
      if (!vi || typeof vi !== 'object' || vi.ok === false) continue;
      const arr = Array.isArray(vi.inspectedSha256s) ? vi.inspectedSha256s : [];
      for (const s of arr) {
        const clean = String(s || '').trim().toLowerCase();
        if (/^[0-9a-f]{64}$/.test(clean)) shas.add(clean);
      }
    } catch {}
  }
  return [...shas];
}

function normalizeEngineAuditSummaries(parsed, reportPaths, root) {
  const rawSurface = parsed?.surfaceSummary && typeof parsed.surfaceSummary === 'object' ? parsed.surfaceSummary : null;
  const guiCount = Number(rawSurface?.guiReportCount || 0);
  const cliCount = Number(rawSurface?.cliReportCount || 0);
  const serverCount = Number(rawSurface?.serverReportCount || 0);
  const overallSurface =
    guiCount > 0 && (cliCount > 0 || serverCount > 0)
      ? 'mixed'
      : guiCount > 0
        ? 'gui'
        : serverCount > 0 && cliCount === 0
          ? 'server'
          : 'cli';
  const surfaceSummary = rawSurface
    ? { ...rawSurface, overallSurface }
    : { guiReportCount: 0, cliReportCount: 0, serverReportCount: 0, downgradeAttemptCount: 0, reports: [], overallSurface };

  const rawVisual = parsed?.visualSummary && typeof parsed.visualSummary === 'object' ? parsed.visualSummary : null;
  const verifiedImages = Array.isArray(rawVisual?.verifiedImages) ? rawVisual.verifiedImages : [];
  const normalizedImages = verifiedImages.map((img) => {
    const absPath = img?.absPath ? resolve(img.absPath) : '';
    const relPath =
      img?.relPath ||
      (absPath && root ? normalizeRelPosix(relative(root, absPath)) : '');
    const displayPath = relPath && !relPath.startsWith('..') ? relPath : absPath;
    return {
      path: displayPath,
      absPath,
      sha256: String(img?.sha256 || '').toLowerCase(),
      width: Number(img?.width || 0),
      height: Number(img?.height || 0),
      format: String(img?.format || ''),
      bytes: Number(img?.bytes || 0),
    };
  });
  const visualRequired = guiCount > 0;
  const visualSummary = {
    ...(rawVisual || {}),
    required: visualRequired,
    ok: visualRequired
      ? normalizedImages.length >= 1 &&
        Number(rawVisual?.invalidScreenshots || 0) === 0 &&
        Number(rawVisual?.degenerateScreenshots || 0) === 0
      : true,
    passingCount: normalizedImages.length,
    images: normalizedImages,
  };

  const rawContent =
    parsed?.contentIntegritySummary && typeof parsed.contentIntegritySummary === 'object'
      ? parsed.contentIntegritySummary
      : null;
  const auditedGuiReports = Number(rawContent?.auditedGuiReports || 0);
  const unauditedGuiReports = Number(rawContent?.unauditedGuiReports || 0);
  const garbledFindingCount = Number(rawContent?.garbledFindingCount || 0);
  const contentRequired = guiCount > 0;
  const contentIntegritySummary = {
    ...(rawContent || {}),
    required: contentRequired,
    ok: contentRequired
      ? auditedGuiReports > 0 && unauditedGuiReports === 0 && garbledFindingCount === 0
      : garbledFindingCount === 0,
    auditedReportCount: auditedGuiReports,
    sampledTextCount: auditedGuiReports,
    garbledCount: garbledFindingCount,
  };

  const rawVi =
    parsed?.visualInspectionSummary && typeof parsed.visualInspectionSummary === 'object'
      ? parsed.visualInspectionSummary
      : null;
  const declaredShas = collectDeclaredVisualInspectionShas(reportPaths);
  const verifiedShaSet = new Set(normalizedImages.map((i) => i.sha256).filter(Boolean));
  const matchedDeclaredShas = declaredShas.filter((s) => verifiedShaSet.has(s));
  const visualInspectionSummary = {
    ...(rawVi || {}),
    required: visualRequired,
    declared: declaredShas.length > 0,
    ok: matchedDeclaredShas.length > 0,
    inspectedSha256s: matchedDeclaredShas,
  };

  return {
    surfaceSummary,
    visualSummary,
    contentIntegritySummary,
    visualInspectionSummary,
  };
}

function auditQaReportsViaEngine(root, reportPaths, profile, opts = {}) {
  if (!Array.isArray(reportPaths) || reportPaths.length === 0) {
    return {
      ok: false,
      code: 'MISSING_STRUCTURED_QA_REPORT',
      reportCount: 0,
      violationCount: 1,
      violations: [
        {
          code: 'MISSING_STRUCTURED_QA_REPORT',
          message: '全功能验收机器人或产物验收必须产出至少 1 份结构化 QA JSON 报告并通过 audit-qa-report 校验',
        },
      ],
      reportPaths: [],
    };
  }

  for (const rp of reportPaths) {
    const preCheck = inspectReportForUnitTestForgery(rp, root, profile);
    if (!preCheck.ok) {
      return {
        ok: false,
        code: 'QA_REPORT_AUDIT_FAILED',
        subcode: preCheck.code,
        reportCount: reportPaths.length,
        violationCount: 1,
        violations: [{ code: preCheck.code, source: rp, message: preCheck.message }],
        reportPaths,
      };
    }
  }

  const engineScript = resolveStudioEngineScriptPath(root);
  if (!engineScript) {
    return {
      ok: false,
      code: 'STUDIO_ENGINE_NOT_FOUND',
      reportCount: reportPaths.length,
      violationCount: 1,
      violations: [{ code: 'STUDIO_ENGINE_NOT_FOUND', message: '未找到 studio-engine.mjs，无法执行 audit-qa-report 校验' }],
      reportPaths,
    };
  }

  const cliArgs = [engineScript, 'audit-qa-report', '--project', root];
  const targetPlatform = typeof opts?.targetPlatform === 'string' ? opts.targetPlatform.trim() : '';
  if (targetPlatform) {
    cliArgs.push('--platform', targetPlatform);
  }
  for (const rp of reportPaths) {
    cliArgs.push('--report', rp);
  }
  const run = spawnSync(process.execPath, cliArgs, {
    cwd: root,
    encoding: 'utf8',
    timeout: 60000,
    windowsHide: true,
  });
  const parsed = safeJsonParse(run.stdout || '', null);
  const summaries = normalizeEngineAuditSummaries(parsed, reportPaths, root);
  const ok =
    run.status === 0 &&
    Boolean(parsed && parsed.ok === true && Number(parsed.violationCount ?? -1) === 0);

  if (!ok) {
    const violations = Array.isArray(parsed?.violations) && parsed.violations.length > 0
      ? parsed.violations.slice(0, 10)
      : [{ code: parsed?.code || 'QA_REPORT_AUDIT_FAILED', message: (run.stderr || run.stdout || 'audit-qa-report failed').slice(0, 300) }];
    return {
      ok: false,
      code: 'QA_REPORT_AUDIT_FAILED',
      engineCode: parsed?.code || null,
      reportCount: Number(parsed?.reportCount || reportPaths.length),
      violationCount: Number(parsed?.violationCount || violations.length),
      violations,
      reportPaths,
      ...summaries,
    };
  }

  return {
    ok: true,
    code: 'QA_REPORT_AUDIT_PASSED',
    reportCount: Number(parsed.reportCount || reportPaths.length),
    violationCount: 0,
    violations: [],
    reportPaths,
    ...summaries,
  };
}

function findNonPlaceholderDeviceId(node, depth = 0) {
  if (!node || typeof node !== 'object' || depth > 3) return '';
  if (Array.isArray(node)) {
    for (const item of node.slice(0, 20)) {
      const hit = findNonPlaceholderDeviceId(item, depth + 1);
      if (hit) return hit;
    }
    return '';
  }
  for (const key of ['deviceId', 'adbSerial', 'deviceSerial', 'adbDevice', 'serial', 'device_id', 'adb_serial']) {
    const val = typeof node[key] === 'string' ? node[key].trim() : '';
    if (val && !PLACEHOLDER_DEVICE_ID_RE.test(val)) return val;
  }
  for (const nestedKey of ['runtimeEvidence', 'device', 'android', 'meta', 'telemetry', 'environment', 'target']) {
    if (node[nestedKey] && typeof node[nestedKey] === 'object') {
      const hit = findNonPlaceholderDeviceId(node[nestedKey], depth + 1);
      if (hit) return hit;
    }
  }
  return '';
}

function hasRealRuntimeStepOrMetric(doc) {
  if (!doc || typeof doc !== 'object') return false;
  if (Array.isArray(doc.cases) && doc.cases.length > 0) return true;
  if (Array.isArray(doc.steps) && doc.steps.length > 0) return true;
  if (Array.isArray(doc.scenarios) && doc.scenarios.length > 0) return true;
  if (Array.isArray(doc.checks) && doc.checks.length > 0) return true;
  if (doc.metrics && typeof doc.metrics === 'object' && Object.keys(doc.metrics).length > 0) return true;
  if (doc.gfxinfo || doc.frameStats || doc.logcat) return true;
  if (typeof doc.passed === 'number' && doc.passed > 0) return true;
  return false;
}

function isDirectAndroidRuntimeSegment(cmdStr) {
  for (const seg of unwrapSubshellCommands(cmdStr)) {
    const head = extractSegmentHead(seg);
    if (!head.firstWord) continue;
    const rawTokens = tokenizeCommandArgs(head.argsRest);
    const { toolWord, toolTokens } = unwrapCommandRunner(head.firstWord, head.rawHead, rawTokens);
    if (toolWord === 'adb') {
      const nonFlags = [];
      for (let i = 0; i < toolTokens.length; i++) {
        const tok = toolTokens[i];
        if (/^(?:-s|-t|-H|-P|-L)$/.test(tok)) {
          i++;
          continue;
        }
        if (tok.startsWith('-')) continue;
        nonFlags.push(tok.toLowerCase());
      }
      if (nonFlags[0] === 'shell' && nonFlags[1] === 'am' && nonFlags[2] === 'instrument') {
        return true;
      }
    } else if (toolWord === 'gradle' || toolWord === 'gradlew') {
      const { active } = collectGradleTasksExcludingSkipped(toolTokens);
      if (active.some((t) => /^(?:[:a-z0-9_-]*:)?connected[a-z0-9_]*androidtest$/i.test(t))) {
        return true;
      }
    } else if (toolWord === 'flutter') {
      const flSub = findFirstSubcommand(toolTokens, FLUTTER_VALUED_FLAGS).toLowerCase();
      if (flSub === 'drive') return true;
    }
  }
  return false;
}

function checkAndroidRuntimeEvidence(cmdStr, combinedOut, reportPaths) {
  if (isDirectAndroidRuntimeSegment(cmdStr)) {
    if (!ANDROID_NO_DEVICE_OUT_RE.test(combinedOut)) {
      return { ok: true, source: 'direct_android_runner' };
    }
    return {
      ok: false,
      reason: 'Android 真机测试输出显示无可用设备连接（no devices / offline）',
    };
  }

  for (const rp of Array.isArray(reportPaths) ? reportPaths : []) {
    const doc = safeJsonParse(readFileSync(rp, 'utf8'), null);
    if (!doc || typeof doc !== 'object') continue;
    const deviceId = findNonPlaceholderDeviceId(doc);
    if (deviceId && hasRealRuntimeStepOrMetric(doc)) {
      return { ok: true, source: 'qa_report', deviceId, reportPath: rp };
    }
  }

  return {
    ok: false,
    reason: 'Android 验收缺少真实设备/运行时触达证据（报告需包含非占位 deviceId/adbSerial/deviceSerial/runtimeEvidence.adbDevice 及真实运行步骤/指标，或直接通过 adb instrument / connectedAndroidTest / flutter drive 真机执行）',
  };
}

const WIN_CMD_WRAP_BIN_RE = /^(?:npm|npx|pnpm|yarn|pnpx|corepack|gradlew)$/i;
const UNSAFE_WIN_CMD_CHAR_RE = /["\r\n\0%!&|<>^]/;

function quoteWinCmdArg(arg) {
  const raw = String(arg ?? '');
  if (raw === '') return '""';
  const escaped = raw.replace(/(\\+)$/, '$1$1');
  return `"${escaped}"`;
}

function buildWinCmdLine(bin, args) {
  const safeBareBin = /^[A-Za-z0-9._-]+$/.test(String(bin || ''));
  // Windows cmd.exe 裸命令加引号会破坏 %~dp0 解析
  const headPart = safeBareBin ? String(bin) : quoteWinCmdArg(bin);
  const parts = [headPart, ...(Array.isArray(args) ? args.map(quoteWinCmdArg) : [])];
  return `"${parts.join(' ')}"`;
}

export function stripAuditedQaReportJsonFromStdout(stdout, auditedReportContents) {
  let cleaned = String(stdout || '').replace(/\r\n/g, '\n');
  if (!cleaned || !Array.isArray(auditedReportContents) || auditedReportContents.length === 0) {
    return cleaned;
  }
  const snippets = [];
  for (const rawContent of auditedReportContents) {
    const trimmed = String(rawContent || '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n').trim();
    if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) continue;
    const parsed = safeJsonParse(trimmed, null);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) continue;
    snippets.push(trimmed);
    const pretty = JSON.stringify(parsed, null, 2);
    const compact = JSON.stringify(parsed);
    if (pretty && pretty !== trimmed) snippets.push(pretty);
    if (compact && compact !== trimmed && compact !== pretty) snippets.push(compact);
  }
  const uniqueSnippets = [...new Set(snippets)].sort((a, b) => b.length - a.length);
  for (const snippet of uniqueSnippets) {
    if (cleaned.includes(snippet)) {
      cleaned = cleaned.split(snippet).join('');
    }
  }
  return cleaned;
}

function collectAuditedPassingReportContents(qaReportPaths, qaAudit) {
  if (!qaAudit || qaAudit.ok !== true || Number(qaAudit.violationCount ?? -1) !== 0) return [];
  const contents = [];
  for (const rp of Array.isArray(qaReportPaths) ? qaReportPaths : []) {
    let raw = '';
    try {
      raw = readFileSync(rp, 'utf8');
    } catch {
      continue;
    }
    const doc = safeJsonParse(raw, null);
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) continue;
    const isExplicitFail =
      doc.ok === false ||
      doc.passed === false ||
      (typeof doc.failed === 'number' && doc.failed > 0) ||
      (doc.exitCode !== undefined && Number(doc.exitCode) !== 0) ||
      (typeof doc.verdict === 'string' && /^(?:FAIL|FAILED|ERROR|REJECTED)$/i.test(doc.verdict.trim())) ||
      (typeof doc.status === 'string' && /^(?:FAIL|FAILED|ERROR|REJECTED)$/i.test(doc.status.trim()));
    if (isExplicitFail) continue;
    contents.push(raw);
  }
  return contents;
}

function resolveWinCmdTarget(commandArgs) {
  if (process.platform !== 'win32' || !Array.isArray(commandArgs) || commandArgs.length === 0) return null;
  const trimmedBin = String(commandArgs[0] || '').trim().replace(/^["']|["']$/g, '');
  if (!trimmedBin || /\.ps1$/i.test(trimmedBin)) return null;
  if (!/\.(?:cmd|bat)$/i.test(trimmedBin) && !WIN_CMD_WRAP_BIN_RE.test(trimmedBin)) return null;
  const baseNoExt = basename(trimmedBin).replace(/\.(?:cmd|bat)$/i, '');
  const targetCmdBin = /\.(?:cmd|bat)$/i.test(trimmedBin)
    ? trimmedBin
    : /^gradlew$/i.test(baseNoExt)
      ? `${trimmedBin}.bat`
      : `${trimmedBin}.cmd`;
  return { targetCmdBin, execArgs: commandArgs.slice(1) };
}

function checkUnsafeWinCmdArgs(commandArgs) {
  const winCmd = resolveWinCmdTarget(commandArgs);
  if (!winCmd) return null;
  const winCheckArgs = [winCmd.targetCmdBin, ...winCmd.execArgs];
  const badIdx = winCheckArgs.findIndex((tok) => UNSAFE_WIN_CMD_CHAR_RE.test(String(tok ?? '')));
  if (badIdx === -1) return null;
  const reason = `Windows cmd.exe 调度参数 #${badIdx} 含禁用元字符，已 Fail-Closed 拒绝执行以防范 BatBadBut 命令注入`;
  process.stderr.write(`[UNSAFE_WIN_CMD_ARG] ${reason}\n`);
  return { ok: false, exitCode: 2, error: 'UNSAFE_WIN_CMD_ARG', reason };
}

export function runVerifiedRuntimeCommand({
  projectDir,
  platform = 'desktop',
  platformExplicit = false,
  scope = 'platform',
  artifactPath = '',
  scenarios = '',
  reportPaths = [],
  commandArgs = [],
}) {
  if (!projectDir || !commandArgs || commandArgs.length === 0) {
    return { ok: false, error: 'RUN_VERIFIED_MISSING_ARGS' };
  }
  const unsafeWinCmd = checkUnsafeWinCmdArgs(commandArgs);
  if (unsafeWinCmd) return unsafeWinCmd;
  const root = resolve(projectDir);
  const normScope = String(scope || 'platform').toLowerCase();
  const cmdStr = commandArgs.join(' ');
  const profile = loadStudioProjectProfile(root);

  const cmdCls = classifyVerifyCommand(cmdStr, commandArgs, root, profile);
  if (!cmdCls.ok) {
    return {
      ok: false,
      exitCode: 2,
      error: cmdCls.code,
      subcode: cmdCls.subcode || null,
      reason: cmdCls.reason,
    };
  }

  const suiteInfo = discoverFullAcceptSuitesByPlatform(root, profile);
  const fullSuites = suiteInfo.all;
  const realPlatforms = detectProjectRealPlatforms(root, profile);
  const pkgScripts = loadPackageScripts(root);

  if (normScope === 'full-accept') {
    if (AD_HOC_LOCAL_PROBE_RE.test(cmdStr)) {
      return {
        ok: false,
        exitCode: 2,
        error: 'LOCAL_PROBE_CANNOT_REPLACE_FULL_ROBOT',
        reason: `严禁用临时局部探针 (${cmdStr}) 顶替项目官方全功能验收机器人 (${fullSuites.join(' / ') || 'verify:accept / e2e-robot'})！`,
      };
    }
    if (fullSuites.length > 0 && !commandMatchesFullAcceptSuite(cmdStr, fullSuites, pkgScripts)) {
      return {
        ok: false,
        exitCode: 2,
        error: 'COMMAND_NOT_OFFICIAL_FULL_ACCEPT_SUITE',
        expectedSuites: fullSuites,
        reason: `命令 (${cmdStr}) 不匹配本项目官方全功能验收套件（${fullSuites.join(' / ')}），拒签 full-accept 通关回执！`,
      };
    }
    const entryCheck = validateRobotSuiteEntry(root, cmdStr, pkgScripts, profile);
    if (!entryCheck.ok) {
      return {
        ok: false,
        exitCode: 2,
        error: entryCheck.code || 'INVALID_ROBOT_ENTRY',
        reason: entryCheck.reason,
      };
    }
  } else if (AD_HOC_LOCAL_PROBE_RE.test(cmdStr) && hasOfficialVerifyOrProbe(root, profile, fullSuites)) {
    return {
      ok: false,
      exitCode: 2,
      error: 'LOCAL_PROBE_REJECTED_OFFICIAL_VERIFY_EXISTS',
      reason: `项目已存在正式验证/探针套件，严禁用临时脚本 (${cmdStr}) 冒充正式真机验证！`,
    };
  }

  let receiptKey;
  let coveredPlatforms = [];
  const normPlat = String(platform || 'desktop').toLowerCase();

  if (normScope === 'full-accept') {
    const cmdPlatSet = new Set(classifySuiteTargetPlatforms(cmdStr));
    for (const plat of ['desktop', 'android', 'web', 'server']) {
      const platSuites = suiteInfo.byPlatform?.[plat] || [];
      if (platSuites.length > 0 && commandMatchesSuiteList(cmdStr, platSuites, pkgScripts)) {
        cmdPlatSet.add(plat);
      }
    }
    const cmdPlats = [...cmdPlatSet];
    const matchesGeneral = suiteInfo.general.length > 0 && commandMatchesSuiteList(cmdStr, suiteInfo.general, pkgScripts);
    const separatePlats = Object.entries(suiteInfo.byPlatform)
      .filter(([, arr]) => arr.length > 0)
      .map(([k]) => k);
    const otherSeparatePlats = separatePlats.filter((p) => !cmdPlats.includes(p));
    const uncoveredBySeparate = realPlatforms.filter((p) => !separatePlats.includes(p));

    if (
      platformExplicit &&
      normPlat &&
      normPlat !== 'all' &&
      normPlat !== 'full-accept' &&
      ((cmdPlats.length > 0 && !cmdPlats.includes(normPlat)) || otherSeparatePlats.includes(normPlat))
    ) {
      return {
        ok: false,
        exitCode: 2,
        error: 'PLATFORM_SUITE_MISMATCH',
        requestedPlatform: normPlat,
        commandPlatforms: cmdPlats,
        reason: `命令 (${cmdStr}) 未匹配 ${normPlat} 端独立验收套件，禁止跨端或借通用脚本伪签 ${normPlat} 端 full-accept 回执！`,
      };
    }

    if (
      platformExplicit &&
      (normPlat === 'all' || normPlat === 'full-accept') &&
      cmdPlats.length > 0 &&
      !matchesGeneral
    ) {
      return {
        ok: false,
        exitCode: 2,
        error: 'PLATFORM_SUITE_MISMATCH',
        requestedPlatform: normPlat,
        commandPlatforms: cmdPlats,
        reason: `纯单端验收套件 (${cmdStr} -> ${cmdPlats.join('/')}) 未登记为通用套件，禁止以 --platform ${normPlat} 冒签通用 full-accept 回执！`,
      };
    }

    const artPlats = artifactPath ? [...new Set(detectPlatformFromText(artifactPath))] : [];
    const illegalArtPlats = artPlats.filter(
      (p) => otherSeparatePlats.includes(p) || (cmdPlats.length > 0 && !cmdPlats.includes(p)),
    );
    if (illegalArtPlats.length > 0) {
      return {
        ok: false,
        exitCode: 2,
        error: 'PLATFORM_SUITE_MISMATCH',
        requestedPlatform: normPlat,
        commandPlatforms: cmdPlats,
        artifactPlatforms: artPlats,
        reason: `产物路径 (${artifactPath}) 指向未由本命令覆盖的平台 (${illegalArtPlats.join('/')})，禁止借 --artifact 跨端伪覆其他端！`,
      };
    }

    const resolveGeneralCovered = () => {
      if (artPlats.length > 0) return artPlats;
      if (cmdPlats.length > 0) return [...cmdPlats];
      if (separatePlats.length > 0) return [...uncoveredBySeparate];
      return realPlatforms.length > 0 ? [...realPlatforms] : ['desktop'];
    };

    if (platformExplicit && (normPlat === 'all' || normPlat === 'full-accept')) {
      receiptKey = 'full-accept';
      coveredPlatforms = resolveGeneralCovered();
    } else if (platformExplicit && normPlat) {
      receiptKey = `full-accept-${normPlat}`;
      coveredPlatforms = [normPlat];
    } else if (matchesGeneral) {
      receiptKey = 'full-accept';
      coveredPlatforms = resolveGeneralCovered();
    } else if (cmdPlats.length === 1) {
      receiptKey = `full-accept-${cmdPlats[0]}`;
      coveredPlatforms = [cmdPlats[0]];
    } else {
      receiptKey = 'full-accept';
      coveredPlatforms = resolveGeneralCovered();
    }
  } else {
    receiptKey = normPlat;
    coveredPlatforms = [normPlat];
  }

  const explicitOutputPaths = extractExplicitOutputPathsFromCommand(root, commandArgs);
  const beforeReportSnap = snapshotAuditJsonFiles(root, [...(Array.isArray(reportPaths) ? reportPaths : []), ...explicitOutputPaths]);
  const startedAt = Date.now();
  let execBin = commandArgs[0];
  let execArgs = commandArgs.slice(1);
  let useShell = false;
  let winVerbatim = false;
  if (process.platform === 'win32') {
    const trimmedBin = String(execBin || '').trim().replace(/^["']|["']$/g, '');
    const winCmd = resolveWinCmdTarget(commandArgs);
    if (/\.ps1$/i.test(trimmedBin)) {
      execArgs = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', trimmedBin, ...execArgs];
      execBin = 'powershell.exe';
    } else if (winCmd) {
      execArgs = ['/d', '/s', '/c', buildWinCmdLine(winCmd.targetCmdBin, winCmd.execArgs)];
      execBin = process.env.ComSpec || 'cmd.exe';
      winVerbatim = true;
    } else if (commandArgs.length === 1) {
      if (existsSync(resolve(root, trimmedBin))) {
        execBin = trimmedBin;
      } else if (/\s/.test(trimmedBin)) {
        useShell = true;
      }
    }
  }
  const run = spawnSync(execBin, execArgs, {
    cwd: root,
    encoding: 'utf8',
    shell: useShell,
    windowsVerbatimArguments: winVerbatim,
    windowsHide: true,
    timeout: 900000,
  });
  const finishedAt = Date.now();
  const exitCode = typeof run.status === 'number' ? run.status : 1;
  const abortedSignal = run.signal || null;
  const timedOut = Boolean(run.error && run.error.code === 'ETIMEDOUT');
  const spawnError = run.error && !timedOut ? run.error : null;
  const spawnErrorCode = spawnError ? `SPAWN_ERROR_${spawnError.code || 'UNKNOWN'}` : null;
  const spawnErrorLine = spawnError ? `[SPAWN_ERROR] ${spawnError.message || String(spawnError)}` : '';
  if (spawnErrorLine) {
    process.stderr.write(`${spawnErrorLine}\n`);
  }
  const rawStdout = run.stdout || '';
  const rawStderr = `${run.stderr || ''}${spawnErrorLine ? (run.stderr ? '\n' : '') + spawnErrorLine : ''}`;
  const combinedOut = `${rawStdout}\n${rawStderr}`;
  const evFail = checkRecentEvidenceFailure(root, startedAt, {
    platform: receiptKey,
    coveredPlatforms,
    explicitOutputPaths,
  });

  const qaReportPaths = collectRunQaReportPaths(
    root,
    beforeReportSnap,
    startedAt,
    reportPaths,
    explicitOutputPaths,
    combinedOut,
    coveredPlatforms,
  );
  const qaReportSha256s = {};
  for (const rp of qaReportPaths) {
    const h = sha256File(rp);
    if (h) {
      const relKey = normalizeRelPosix(relative(root, rp));
      qaReportSha256s[relKey && !relKey.startsWith('..') ? relKey : rp] = h;
    }
  }

  let passed = exitCode === 0 && !abortedSignal && !timedOut && !spawnError && !evFail;
  let qaAudit = null;
  let androidRuntimeEvidenceOk = null;
  let rejectError = spawnErrorCode;
  let rejectReason = spawnError ? spawnErrorLine : null;

  const targetsServerOnly =
    (coveredPlatforms.length === 1 && coveredPlatforms[0] === 'server') ||
    (platformExplicit && normPlat === 'server') ||
    receiptKey === 'full-accept-server';
  const auditTargetPlatform = targetsServerOnly
    ? 'server'
    : platformExplicit && ['android', 'ios', 'web', 'desktop'].includes(normPlat)
      ? normPlat
      : coveredPlatforms.length === 1 &&
          ['android', 'ios', 'web', 'desktop'].includes(coveredPlatforms[0]) &&
          realPlatforms.length > 0
        ? coveredPlatforms[0]
        : '';

  if (passed) {
    qaAudit = auditQaReportsViaEngine(root, qaReportPaths, profile, { targetPlatform: auditTargetPlatform });
    if (!qaAudit.ok) {
      passed = false;
      rejectError = qaAudit.code || 'QA_REPORT_AUDIT_FAILED';
      rejectReason = qaAudit.violations?.[0]?.message || '结构化 QA 报告未通过 audit-qa-report 校验';
    }
  }

  const auditedPassingContents = collectAuditedPassingReportContents(qaReportPaths, qaAudit);
  const stdoutForFatalScan =
    auditedPassingContents.length > 0
      ? stripAuditedQaReportJsonFromStdout(rawStdout, auditedPassingContents)
      : rawStdout;
  const fatalOutputHit = exitCode === 0 && RUNTIME_OUTPUT_FATAL_RE.test(`${stdoutForFatalScan}\n${rawStderr}`);
  if (fatalOutputHit) {
    passed = false;
    if (!rejectError || rejectError === 'MISSING_STRUCTURED_QA_REPORT') {
      rejectError = 'FATAL_ERROR_IN_OUTPUT';
      rejectReason = '运行输出（非已审计合规 QA 报告正文或 stderr）命中致命错误特征 (FATAL_ERROR_IN_OUTPUT)，拒签通过回执';
      process.stderr.write(`[FATAL_ERROR_IN_OUTPUT] ${rejectReason}\n`);
    }
  }

  const targetsAndroid =
    coveredPlatforms.includes('android') ||
    normPlat === 'android' ||
    receiptKey === 'full-accept-android';
  if (targetsAndroid) {
    if (passed) {
      const androidEv = checkAndroidRuntimeEvidence(cmdStr, combinedOut, qaReportPaths);
      androidRuntimeEvidenceOk = androidEv.ok;
      if (!androidEv.ok) {
        passed = false;
        rejectError = 'ANDROID_RUNTIME_EVIDENCE_MISSING';
        rejectReason = androidEv.reason;
      }
    } else {
      androidRuntimeEvidenceOk = false;
    }
  }

  const fp = captureWorkspaceGitFingerprint(root);
  const absArtifact = artifactPath ? (isAbsolute(artifactPath) ? resolve(artifactPath) : resolve(root, artifactPath)) : null;
  const artifactSha = absArtifact && existsSync(absArtifact) ? sha256File(absArtifact) : null;

  const statePath = resolveWorkspaceStatePath(root);
  const state = loadGateState(statePath, root);
  const cbStatus = readCircuitBreakerStatus(root, state);
  const verifiedAtMs = Math.max(
    finishedAt,
    (state.invalidatedAt || 0) + 1,
    (cbStatus.trippedAtMs || 0) + 1,
  );

  const auditDir = join(root, '.audit');
  mkdirSync(auditDir, { recursive: true });
  const receiptPath = join(auditDir, `runtime-verify-${receiptKey}.json`);

  const receipt = {
    schema: 5,
    ok: passed,
    scope: normScope,
    platform: receiptKey,
    coveredPlatforms,
    surfaceKind: qaAudit?.surfaceSummary?.overallSurface || (targetsServerOnly ? 'server' : 'cli'),
    visualEvidence: qaAudit?.visualSummary || { required: false, ok: true, passingCount: 0, images: [] },
    contentIntegrity: qaAudit?.contentIntegritySummary || {
      required: false,
      ok: true,
      auditedReportCount: 0,
      sampledTextCount: 0,
      garbledCount: 0,
    },
    visualInspection: qaAudit?.visualInspectionSummary || { declared: false, ok: false, inspectedSha256s: [] },
    projectDir: root,
    command: cmdStr.slice(0, 400),
    scenarios: String(scenarios || '').slice(0, 400),
    exitCode,
    abortedSignal,
    timedOut,
    fatalOutputHit,
    evidenceFailure: evFail || null,
    qaReportPaths,
    qaReportSha256s,
    qaAudit,
    androidRuntimeEvidenceOk,
    error: rejectError,
    durationMs: finishedAt - startedAt,
    verifiedAtMs,
    verifiedAt: new Date(verifiedAtMs).toISOString(),
    treeDigest: fp.digest || null,
    artifactPath: absArtifact,
    artifactSha256: artifactSha,
    stdoutTail: (run.stdout || '').slice(-1000),
    stderrTail: rawStderr.slice(-600),
  };
  receipt.integritySig = signReceiptPayload(receipt);
  writeFileSync(receiptPath, JSON.stringify(receipt, null, 2) + '\n', 'utf8');

  state.activeVerifyRun = null;
  if (passed) {
    state.lastRuntimeVerifyFailed = false;
    state.lastRuntimeVerifyFailure = null;
    state.runtimeVerifyPassedAt = verifiedAtMs;
    state.anyTestPassedAt = verifiedAtMs;
    state.lastTestFailed = false;
    state.runtimeVerifyPlatforms[receiptKey] = { at: verifiedAtMs, source: 'signed_receipt', path: receiptPath };
    for (const cp of coveredPlatforms) {
      state.runtimeVerifyPlatforms[cp] = { at: verifiedAtMs, source: 'signed_receipt', path: receiptPath };
    }
    state.stopBlockCount = 0;
  } else if (abortedSignal || timedOut) {
    invalidateByKill(state, finishedAt);
    state.lastRuntimeVerifyFailure = timedOut ? 'VERIFY_TIMED_OUT' : `VERIFY_ABORTED_${abortedSignal}`;
  } else {
    state.lastRuntimeVerifyFailed = true;
    state.lastRuntimeVerifyFailure =
      rejectError || evFail || (fatalOutputHit ? 'FATAL_ERROR_IN_OUTPUT' : `EXIT_${exitCode}`);
    delete state.runtimeVerifyPlatforms[receiptKey];
    for (const cp of coveredPlatforms) delete state.runtimeVerifyPlatforms[cp];
  }
  saveGateState(statePath, state);

  appendDecisionTsv(root, {
    agent: 'pstack-qa-monkey',
    task: `run-verified:${receiptKey}`,
    decision: passed
      ? '真机/全功能验收通过并签发防伪回执'
      : `真机/全功能验收拒签 (${rejectError || `EXIT_${exitCode}`})`,
    verificationCmd: cmdStr,
    result: passed ? 'PASS' : `FAILED:${rejectError || exitCode}`,
  });
  appendCollabLog(root, {
    from: 'pstack-qa-monkey',
    to: 'pstack-mode',
    badge: passed ? '✅ 验收通过' : '❌ 验收拒签',
    title: `运行态验收 (${receiptKey})`,
    message: cmdStr,
    diff: passed ? '-' : String(rejectReason || rejectError || evFail || `exitCode=${exitCode}`),
    conclusion: passed ? 'PASS' : 'FAILED',
  });

  return {
    ok: passed,
    error: rejectError || undefined,
    reason: rejectReason || undefined,
    receiptPath,
    receipt,
  };
}

export function formatHostOutput(event, result, host = 'antigravity') {
  const h = String(host || 'antigravity').toLowerCase();
  if (h === 'claude') {
    if (event === 'pre-tool') {
      if (result.decision === 'deny') {
        return {
          hookSpecificOutput: {
            hookEventName: 'PreToolUse',
            permissionDecision: 'deny',
            permissionDecisionReason: result.reason,
          },
        };
      }
      return {};
    }
    if (event === 'stop') {
      if (result.decision === 'continue') {
        return { decision: 'block', reason: result.reason };
      }
      return {};
    }
    return {};
  }
  if (h === 'cursor') {
    if (event === 'pre-tool') {
      if (result.decision === 'deny') {
        return { permission: 'deny', userMessage: result.reason, agentMessage: result.reason };
      }
      return { permission: 'allow' };
    }
    return {};
  }
  if (event === 'pre-tool') {
    if (result.decision === 'deny') {
      return { decision: 'deny', reason: result.reason };
    }
    return { decision: 'allow' };
  }
  if (event === 'stop') {
    if (result.decision === 'continue') {
      return { decision: 'continue', reason: result.reason };
    }
    return {};
  }
  return {};
}

function parseArgs(argv) {
  const out = {
    event: 'stop',
    host: 'antigravity',
    runVerified: false,
    platform: 'desktop',
    platformExplicit: false,
    scope: 'platform',
    project: '',
    artifact: '',
    scenarios: '',
    reports: [],
    commandArgs: [],
  };
  const sepIdx = argv.indexOf('--');
  const ownArgs = sepIdx === -1 ? argv : argv.slice(0, sepIdx);
  if (sepIdx !== -1) out.commandArgs = argv.slice(sepIdx + 1);

  for (let i = 0; i < ownArgs.length; i++) {
    const a = ownArgs[i];
    if (a === '--run-verified') out.runVerified = true;
    else if (a === '--event' && ownArgs[i + 1]) out.event = ownArgs[++i];
    else if (a.startsWith('--event=')) out.event = a.slice('--event='.length);
    else if (a === '--host' && ownArgs[i + 1]) out.host = ownArgs[++i];
    else if (a.startsWith('--host=')) out.host = a.slice('--host='.length);
    else if (a === '--platform' && ownArgs[i + 1]) {
      out.platform = ownArgs[++i];
      out.platformExplicit = true;
    } else if (a.startsWith('--platform=')) {
      out.platform = a.slice('--platform='.length);
      out.platformExplicit = true;
    } else if (a === '--scope' && ownArgs[i + 1]) out.scope = ownArgs[++i];
    else if (a.startsWith('--scope=')) out.scope = a.slice('--scope='.length);
    else if (a === '--project' && ownArgs[i + 1]) out.project = ownArgs[++i];
    else if (a.startsWith('--project=')) out.project = a.slice('--project='.length);
    else if (a === '--artifact' && ownArgs[i + 1]) out.artifact = ownArgs[++i];
    else if (a.startsWith('--artifact=')) out.artifact = a.slice('--artifact='.length);
    else if (a === '--scenarios' && ownArgs[i + 1]) out.scenarios = ownArgs[++i];
    else if (a.startsWith('--scenarios=')) out.scenarios = a.slice('--scenarios='.length);
    else if (a === '--report' && ownArgs[i + 1]) out.reports.push(ownArgs[++i]);
    else if (a.startsWith('--report=')) out.reports.push(a.slice('--report='.length));
  }
  return out;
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
  if (process.env.STUDIO_HOOK_SIMULATE_FAILURE === '1') {
    process.exit(2);
  }
  const opts = parseArgs(process.argv.slice(2));
  if (opts.runVerified) {
    const res = runVerifiedRuntimeCommand({
      projectDir: opts.project || process.cwd(),
      platform: opts.platform,
      platformExplicit: opts.platformExplicit,
      scope: opts.scope,
      artifactPath: opts.artifact,
      scenarios: opts.scenarios,
      reportPaths: opts.reports,
      commandArgs: opts.commandArgs,
    });
    process.stdout.write(JSON.stringify(res, null, 2) + '\n');
    process.exit(res.ok ? 0 : (Number(res.exitCode) || 1));
  }

  let raw = '';
  try {
    raw = readFileSync(0, 'utf8');
  } catch {}
  const payload = safeJsonParse(raw, {}) || {};

  let result = {};
  try {
    if (opts.event === 'pre-tool') {
      result = evaluatePreToolGate(payload);
    } else if (opts.event === 'post-tool') {
      result = evaluatePostToolGate(payload);
    } else if (opts.event === 'stop') {
      result = evaluateStopGate(payload, { host: opts.host });
    }
  } catch (err) {
    logGateEvent({ event: `${opts.event}-exception`, error: err instanceof Error ? err.message : String(err) });
    result = opts.event === 'pre-tool' ? { decision: 'allow' } : {};
  }

  const formatted = formatHostOutput(opts.event, result, opts.host);
  process.stdout.write(JSON.stringify(formatted) + '\n');
  process.exit(0);
}
