import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import {
  appendFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
} from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import {
  BUILT_IN_PRIVATE_DIR_NAMES,
  BUILT_IN_PRIVATE_PATH_RES,
  atomicWriteJson,
  collectProjectSourceHashes,
  isCpDone,
  isPlainObject,
  isSensitivePath,
  loadTrustedProjectExclusions,
  normRel,
  normRelPosix,
  normalizePathForScan,
  normalizePathKey,
  px,
  realpathSafe,
  resolveSafePathInsideRoot,
  safeIsFile,
  safeReadJson,
  sanitizeForExternalReport,
  scrubText,
  sha256File,
  sha256Text,
} from './fs-safety.mjs';
import { detectPlatformsFromPath, detectProjectRealPlatforms, isOut } from './surface.mjs';
import {
  patchTrustedProtectedSnapshot,
  removeApprovedEntriesFromSnapshot,
  writeProtectedAuditFile,
} from './audit-snapshot.mjs';
import { writeSignedVerifyPassFile } from './receipt.mjs';
import {
  SOURCE_CODE_EXT_RE,
  TEST_FILE_RE,
  diffHashMaps,
  findExistingContract,
  resolveStudioAuditDir,
} from './test-runners.mjs';

export const BLANK_CLAUSE_RE =
  /(?:空白|空标题|空标签|空项|空行|空串|空名称|空姓名|空记录|空值|空密码|空输入|过滤空|\bempty\b|\bblank\b)/i;

const DEFERRED_PHASE_RE =
  /(?:等之后|之后再|后续再|下一阶段再|第二阶段再|二期再|暂缓|后续版本再|先不做|留到下一阶段|放到下一阶段)/;

const DATA_EXT_RE = /\.(?:json|jsonl|txt|csv|tsv|md|xml|yaml|yml|html|out|log)$/i;

const SCRIPT_EXT_RE = /\.(?:mjs|cjs|js|ts|py)$/i;

export const PRIVATE_ABS_RES = BUILT_IN_PRIVATE_PATH_RES;

const ENTRY_STOP = new Set(
  'and or to from in of the a an with for on by at as into via is are was were be not no if then else but so that which where when while without must should can will does do did has have had'.split(
    ' ',
  ),
);

const PROSE_VERBS = new Set(
  'removes remove filters filter exports cleans deduplicates deduplicate fixes writes outputs returns handles preserves preserve keeps keep properly correctly safely converts transforms sorts formats ignores skips drops strips trims validates'.split(
    ' ',
  ),
);

const BASE_PERMS = Object.freeze({ liveFunds: false, productionRelease: false });

const isPlaceholder = (t) =>
  /^(?:<[^<>\r\n]+>|\[[^\[\]\r\n]+\]|\{[^{}\r\n]+\}|\$[A-Z_][A-Z0-9_]*|INPUT_FILE|OUTPUT_FILE|IN_FILE|OUT_FILE|DATA_JSON|PAYLOAD)$/i.test(
    String(t || '').trim(),
  );

const RO_NO =
  '(?:严禁|禁止|不得|不准|不允许|暂时不要|先别|先不要|不要?真的|不用(?:真的)?|不必|无需|不需要|不要?|别真的|别|勿)';

const RO_ACT = '(?:改动|修改|更改|变更|写入|改|写|动)';

const RO_TGT = '(?:本?仓库|我的?项目|项目|任何文件|文件|代码库|工程)';

const IMMEDIATE_AUTH_PHRASE_RE =
  /(?:不用|无需|不必|不需要)\s*(?:等|待)(?:我|用户|老板)?(?:明确|亲自)?(?:确认|同意|批准|审批|评审|点头|拍板|授权|认可)/gi;

const GLOBAL_FORBID_RE = new RegExp(
  [
    '先(?:别动手|不要动手|别动|别改|不写代码)',
    '暂(?:不修改|时不改|时不要写)',
    `${RO_NO}\\s*(?:对\\s*${RO_TGT}\\s*(?:做|作)?(?:任何)?${RO_ACT}|(?:做|作)?(?:任何)?${RO_ACT}\\s*(?:任何)?(?:仓库|项目|文件|代码库|工程|落盘)|落盘)`,
    '(?:不用|无需|不必|不需要)\\s*(?:真的|帮我|直接)?(?:改动|修改|更改|变更|写入|修(?:复|改)?|改|写|动)(?:任何)?(?:文件|代码|源码|项目|仓库)?(?=$|[，,。；;！!\\s])',
    '(?:不要?|别)写代码',
    '任何文件都不要动',
    '(?:不要|别|禁止|严禁)动(?:任何文件|我的?项目)',
    '停止写入|改为只读|只审不改|只看(?:不改|不动)|只作评估|只出报告',
    '(?:仅|只)(?:做|要|想|需)(?:(?:请|让)你?)?(?:代码)?(?:审计|评审|评估|审查|检查|分析|诊断|复审|复核)',
    '只读(?:检查|审查|审计|评审|分析|诊断|复审|排查)',
    '代码评审并(?:列出|给出|输出)',
    '\\b(?:audit|investigate|review|read)\\s+only\\b',
    "\\b(?:do\\s+not|don't)\\s+(?:edit|modify|change|touch|write|fix)\\s+(?:any\\s+)?(?:code|files?|source|it)\\b",
    '\\bjust\\s+(?:explain|analyze|review|inspect|diagnose|check|tell)\\b',
  ].join('|'),
  'i',
);

const BARE_CODE_FORBID_RE = new RegExp(
  `(?:(?:不碰|不动)代码|${RO_NO}\\s*${RO_ACT}\\s*(?:任何)?(?:代码|源码))(?!风格|格式|排版|样式|注释|命名)`,
  'i',
);

const READONLY_DOMAIN_NOUN_RE =
  /(?:只读(?:模式|状态|属性|字段|权限|视图|接口|副本|缓存|挂载|连接|查询|账号|账户|角色|配置|文件|表|库|流|设计官|审计官)|[无零]副作用|纯函数|\bside-effect-free\b)/gi;

const SCOPED_NO_TOUCH_RE = new RegExp(
  `${RO_NO}${RO_ACT}\\s*(?:原(?:笔记|件|文件|来的数据|有数据|数据|文档|配置|有接口|有风格|有格式)|(?:用户|历史|已有|生产|线上)数据|源文件|(?:既有|旧)接口|其[他它](?:平台|模块|文件)|外部仓库|数据库|(?:业务|生产|核心|后端|前端)代码|代码(?:风格|格式)|格式|排版|样式|命名|注释|其余部分|文档|说明文档|测试(?:代码|文件)?|配置(?:文件)?)`,
  'gi',
);

const SCOPED_WRITE_RE =
  /(?:[只仅]\s*(?:改|修改|更新|编辑|补|写|动)|允许(?:改|修改|更新|编辑|写))\s*([^，,。；;\n]{1,48})/g;

const WRITE_ACTION_VERB_RE =
  /(?:修(?:复|一下|好)|改(?:好|一下|掉|造|为)|修改|根治|解决|重构|实现|新增|添加|补(?:充|齐)|开发|编写|重写|升级|优化|调整|拆分|合并|迁移|接入|固化|落地|删除|移除|清理|生成|追加|\b(?:fix|implement|refactor|add|create|update|upgrade|rewrite|migrate|remove|build)\b)/i;

const NEGATED_WRITE_CLAUSE_RE = new RegExp(
  `(?:${RO_NO}|不能|先不|暂不|不)\\s*(?:真的|帮我)?(?:${RO_ACT}|删|修复|修|重构|升级)`,
  'g',
);

const LEADING_PURE_AUDIT_RE =
  /^(?:请|帮我|麻烦)?(?:先)?(?:只读|[只仅])(?:审核|审查|审计|审视|审阅|查|排查|定位|看|分析|诊断|评估|复审|复核|评审|核对)/i;

const PURE_REVIEW_SIGNAL_RE =
  /(?:复审|复核|评审|审核|审查|审计|审视|审阅|检查|排查|定位|分析|诊断|评估|核对|看(?:一下|看)|还有(?:没有|什么)[^，,。；;\n]{0,8}问题|(?:如果|若)[^。；;\n]{0,16}(?:没问题|没有问题|通过|可行|合适|可以|无误)[，,\s]{0,3}(?:我|我们)?(?:才|再)(?:让|叫|通知|交给)(?:他|她|对方|他们|开发|团队)|仅(?:提供|给出|输出|列出)[^，,。；;\n]{0,12}(?:建议|方案|意见|报告|思路)|告诉我(?:结果|怎么|如何)|想知道[^，,。；;\n]{0,12}(?:怎么|如何)|\bread-?only\b|\b(?:review|audit|inspect|check|evaluate|analyze|assess|explain|diagnose)\b|只读)/i;

const CHITCHAT_CLAUSE_RE =
  /^(?:慢慢来|(?:别|不|不用)着?急|辛苦了?|谢谢你?|感谢|多谢|麻烦你?了?|拜托了?|加油|太棒了|好的|好吧|行吧|可以的|没问题|有劳了?|请耐心|注意休息|先这样|就这样吧?|thanks?|thank\s+you|no\s+rush|take\s+your\s+time|please)$/i;

const NON_REQ_BOUNDARY_CLAUSE_RE =
  /^(?:(?:最[大小多少]|不(?:超过|少于)|至少|小于|大于|[上下]限|限制[在为]?|<=|>=|<|>|max(?:imum)?|min(?:imum)?)\s*\d+(?:\.\d+)?\s*(?:[KMGT]?i?B|ms|s|秒|分钟|小时|个|条|次|行|px|%)?|(?:(?:不要?|别|不得)(?:改动|改|动)|不影响)\s*(?:其[他它])?(?:模块|代码风格|风格|格式|排版|注释|其余部分|别处))$/i;

const CASUAL_SLOW_PHRASE_RE = /慢慢(?:来|看|做|聊|排查|查|弄)/g;

const APPROVAL_WORD = '(?:确认|同意|批准|审批|评审|点头|拍板|授权|认可)';

const APPROVAL_PHRASE = `(?:(?:我|用户|老板|你)(?:的)?(?:明确|书面|亲自|正式)?${APPROVAL_WORD}|(?:明确|书面|正式)${APPROVAL_WORD}|${APPROVAL_WORD})`;

const DEFERRED_CONFIRM_PAT = `(?:(?:等|待|须|需|经|在|收到)${APPROVAL_PHRASE}(?:[以之]?后)?\\s*(?:才能|才|方可|再行|再去|再开始|再)[^，,。；;\\n]{1,12}|(?:修改|修复|改动|动手|施工|写代码|落盘|执行)[^，,。；;\\n]{0,6}(?:要|需|须|得|必须)?(?:等|待|经|由)${APPROVAL_PHRASE}|未经(?:我|用户|老板)?(?:明确)?${APPROVAL_WORD}[^。；;\\n]{0,12}(?:${RO_NO}|不能|不可))`;

const DEFERRED_CONFIRM_WRITE_RE = new RegExp(DEFERRED_CONFIRM_PAT, 'gi');

const ADVISORY_NOUN_RE =
  /(?:仅|只)?(?:列出|给出|输出|提供|提出|指出|说明|标出|汇总|定位)?[^，,。；;\n]{0,8}(?:修改|修复|改动|重构|优化|改进|变更|整改)(?:建议|方案|意见|步骤|点|清单|计划|报告|思路|方向|结果)/gi;

const PAST_OR_REPORTED_CLAUSE_RE =
  /^(?:(?:上次|之前|此前|刚才|刚刚)[^，,。；;\n]{0,14}|(?:我|他|她|对方|他们|团队|同事)?(?:已经|已|刚刚?|曾经)[^，,。；;\n]{0,16}(?:了|完|过)[^，,。；;\n]{0,8}|(?:他|她|对方|他们|同事|别人|客户)(?:让我|要我|叫我|要求)[^，,。；;\n]{0,18})$/;

const QUESTION_OR_EXPLAIN_CLAUSE_RE =
  /(?:(?:能否|能不能|可不可以|是否(?:可以|能|需要|值得)|怎么|如何)[^，,。；;\n]{0,14}[？?]?$|(?:想知道|告诉我|请说明|请解释)[^，,。；;\n]{0,16}(?:怎么|如何|为什么|为何)|\b(?:how\s+to|whether\s+to|can\s+we)\b)/i;

const CHECK_QUERY_CLAUSE_RE =
  /^(?:请|帮我|麻烦)?(?:再|先|只|仅)?(?:检查|核对|复审|复核|审查|审核|审阅|评审|评估|确认|验证|看(?:一下|看))(?:一下)?[^，,。；;\n]{0,18}(?:是否|有没有|有无|能否|结果|值得)/;

const ATTRIBUTIVE_ACTION_NOUN_RE =
  /(?:(?:他|她|我|对方|团队|同事|本次|上次|原有|已有|新)?(?:新增|修改|修复|改动|升级|提交|优化|重构|添加|编写|删除)的(?:功能|代码|改动|修复|模块|特性|逻辑|接口|结果|补丁|变更|提交|内容|PR)|(?:他|她|他们|对方|团队|同事|本次|上次|这次|这次提交|原有|已有|现有|这个|那个|该|其)的(?:修复|修改|改动|变更|优化|重构|升级|更新|提交|补丁|实现|调整|新增|删除)|(?:升级|修改|修复|更新|改动|重构|优化)后(?:是否|有没有|有无|的))/gi;

const EN_ACTION_NOUN_RE =
  /\b(?:the|this|that|a|an|my|your|his|her|their|our|existing|previous|last|recent|proposed)\s+(?:fix(?:es)?|change[sd]?|updates?|upgrades?|patch(?:es)?|refactors?|additions?|edits?|implementations?|builds?)\b/gi;

const WRITE_SCOPE_FILE_RE =
  /(?:^|[\s，,。；;：:的`"'（(「《])([^\s，,。；;：:`"'（）()「」《》]+\.(?:md|mdx|txt|rst|adoc|json|ya?ml|toml|ini|mjs|cjs|js|ts|jsx|tsx|py|rs|go|java|kt|dart|css|scss|sass|less|html|sh|ps1|bat|cmd))(?=$|[\s，,。；;：:`"'）)「」《》的])/gi;

const WRITE_SCOPE_FORBID_CLAUSE_RE = new RegExp(
  `^${RO_NO}\\s*${RO_ACT}\\s*(?:任何)?(?:业务|生产|核心|后端|前端)?(?:代码|源码|文档|说明文档|测试(?:代码)?|配置)$`,
  'i',
);

const stripQuotedTextForIntent = (text) =>
  String(text || '')
    .replace(/“[^”\r\n]*”/g, ' ')
    .replace(/‘[^’\r\n]*’/g, ' ')
    .replace(/「[^」\r\n]*」/g, ' ')
    .replace(/『[^』\r\n]*』/g, ' ')
    .replace(/"[^"\r\n]*"/g, ' ')
    .replace(/'[^'\r\n]*'/g, ' ');

function extractScopeFilesFromText(raw) {
  const files = [];
  let remainder = String(raw || '');
  for (const m of String(raw || '').matchAll(WRITE_SCOPE_FILE_RE)) {
    const rel = normRelPosix(m[1]).replace(/^\.\//, '');
    if (rel && !rel.startsWith('..') && !isAbsolute(rel)) {
      files.push(rel);
      remainder = remainder.split(m[1]).join(' ');
    }
  }
  return { files: [...new Set(files)], remainder };
}

function mapScopeCategories(raw) {
  let s = String(raw || '').trim();
  if (!s) return [];
  const cats = new Set();
  if (/测试(?:代码|脚本|文件)|单测(?:代码|文件)?|测试|单测|\btests?\b/i.test(s)) {
    cats.add('tests');
    s = s.replace(/测试(?:代码|脚本|文件)|单测(?:代码|文件)?|测试|单测|\btests?\b/gi, ' ');
  }
  if (/技能规则|规则文件|规则|技能|\brules?\b|\bskills?\b/i.test(s)) {
    cats.add('rules');
    s = s.replace(/技能规则|规则文件|规则|技能|\brules?\b|\bskills?\b/gi, ' ');
  }
  if (/说明文档|文档说明|文档|说明|注释|\bdocs?\b|\breadme\b/i.test(s)) {
    cats.add('docs');
    s = s.replace(/说明文档|文档说明|文档|说明|注释|\bdocs?\b|\breadme\b/gi, ' ');
  }
  if (/配置(?:文件|代码)?|设置|\bconfig\b|\bsettings?\b|\bjson\b|\bya?ml\b/i.test(s)) {
    cats.add('config');
    s = s.replace(/配置(?:文件|代码)?|设置|\bconfig\b|\bsettings?\b|\bjson\b|\bya?ml\b/gi, ' ');
  }
  if (/样式(?:代码|文件)?|\bcss\b|\bstyle\b|排版|风格/i.test(s)) {
    cats.add('style');
    s = s.replace(/样式(?:代码|文件)?|\bcss\b|\bstyle\b|排版|风格/gi, ' ');
  }
  if (/(?:业务|生产|核心|后端|前端|源)?代码|源码|\bcode\b/i.test(s)) {
    cats.add('code');
  }
  return [...cats];
}

function isPureWriteScopeHeadClause(clause) {
  const t = String(clause || '').trim();
  const m = /^(?:[只仅]\s*(?:改|修改|更新|编辑|补|写|动)|允许(?:改|修改|更新|编辑|写))\s*([\s\S]+)$/i.exec(t);
  if (!m) return false;
  const { files, remainder } = extractScopeFilesFromText(m[1]);
  const cats = mapScopeCategories(remainder);
  if (!files.length && !cats.length) return false;
  const leftover = remainder
    .replace(
      /(?:测试(?:代码|脚本|文件)|单测(?:代码|文件)?|测试|单测|技能规则|规则文件|规则|技能|说明文档|文档说明|文档|说明|注释|配置(?:文件|代码)?|设置|样式(?:代码|文件)?|(?:业务|生产|核心|后端|前端|源)?代码|源码|根目录|项目根目录|根目录下|文件|目录|里面|里|中|的|和|与|及|还有|以及|\b(?:docs?|tests?|config|settings?|code|style|css|rules?|skills?|readme)\b)/gi,
      '',
    )
    .replace(/[\s，,。；;：:、`'""“”（）()「」《》./\\-]+/g, '');
  return leftover.length === 0;
}

export function analyzeWriteIntent(plainRequest) {
  const t = String(plainRequest || '').trim();
  if (!t)
    return {
      mode: 'writable',
      readOnly: false,
      allowedWriteScope: [],
      forbiddenWriteScope: [],
      allowedFiles: [],
      forbiddenFiles: [],
      signals: {},
    };
  const unquoted = stripQuotedTextForIntent(t);
  const withoutImmediateAuth = unquoted.replace(IMMEDIATE_AUTH_PHRASE_RE, ' ');
  const hasAdvisory = new RegExp(ADVISORY_NOUN_RE.source, 'i').test(unquoted);
  const pre = withoutImmediateAuth.replace(READONLY_DOMAIN_NOUN_RE, '').replace(ADVISORY_NOUN_RE, '');
  const subClauses = splitClausesRespectingBrackets(pre)
    .flatMap((c) => c.split(/(?:然后|接着|随后|之后|再去|再把|再帮我|但是|但|不过)/))
    .map((c) => c.trim())
    .filter(Boolean);
  const [allowedSet, forbiddenSet, allowedFileSet, forbiddenFileSet] = [new Set(), new Set(), new Set(), new Set()];
  for (const m of pre.matchAll(SCOPED_WRITE_RE)) {
    const { files, remainder } = extractScopeFilesFromText(m[1]);
    for (const f of files) allowedFileSet.add(f);
    for (const cat of mapScopeCategories(remainder)) allowedSet.add(cat);
  }
  for (const m of pre.matchAll(SCOPED_NO_TOUCH_RE)) {
    const { files, remainder } = extractScopeFilesFromText(m[0]);
    for (const f of files) forbiddenFileSet.add(f);
    for (const cat of mapScopeCategories(remainder)) forbiddenSet.add(cat);
  }
  const hasDeferred = new RegExp(DEFERRED_CONFIRM_PAT, 'i').test(withoutImmediateAuth);
  const hasBare = BARE_CODE_FORBID_RE.test(pre);
  const hasAllowedAny = allowedSet.size > 0 || allowedFileSet.size > 0;
  if (hasBare && hasAllowedAny) forbiddenSet.add('code');
  const globalForbid = hasDeferred || GLOBAL_FORBID_RE.test(pre) || (hasBare && !hasAllowedAny);
  let [positiveWrite, pureReviewSignal] = [false, hasAdvisory];
  for (let i = 0; i < subClauses.length; i++) {
    const cl = subClauses[i];
    if (PURE_REVIEW_SIGNAL_RE.test(cl)) pureReviewSignal = true;
    if (
      /^(?:为什么|为何|是不是|是否|还有没有)/.test(cl) ||
      PAST_OR_REPORTED_CLAUSE_RE.test(cl) ||
      CHECK_QUERY_CLAUSE_RE.test(cl) ||
      QUESTION_OR_EXPLAIN_CLAUSE_RE.test(cl) ||
      /^(?:(?:如果|若)[^，,。；;\n]{0,12})?(?:我|我们)?(?:才|再)让(?:他|她|对方|他们|开发|团队)/.test(cl) ||
      (i === 0 && LEADING_PURE_AUDIT_RE.test(cl) && (subClauses.length > 1 || /为什么|为何|是不是|是否|能否/.test(cl)))
    )
      continue;
    const stripped = cl
      .replace(ATTRIBUTIVE_ACTION_NOUN_RE, ' ')
      .replace(EN_ACTION_NOUN_RE, ' ')
      .replace(SCOPED_NO_TOUCH_RE, ' ')
      .replace(DEFERRED_CONFIRM_WRITE_RE, ' ')
      .replace(NEGATED_WRITE_CLAUSE_RE, ' ');
    if (WRITE_ACTION_VERB_RE.test(stripped)) positiveWrite = true;
  }
  if (
    !pureReviewSignal &&
    PURE_REVIEW_SIGNAL_RE.test(pre.replace(SCOPED_NO_TOUCH_RE, '').replace(DEFERRED_CONFIRM_WRITE_RE, ''))
  )
    pureReviewSignal = true;
  const [allowedWriteScope, forbiddenWriteScope, allowedFiles, forbiddenFiles] = [
    [...allowedSet],
    [...forbiddenSet],
    [...allowedFileSet],
    [...forbiddenFileSet],
  ];
  const mode = globalForbid
    ? 'read_only'
    : allowedWriteScope.length || allowedFiles.length
      ? 'scoped_writable'
      : positiveWrite
        ? 'writable'
        : pureReviewSignal
          ? 'read_only'
          : 'writable';
  return {
    mode,
    readOnly: mode === 'read_only',
    allowedWriteScope,
    forbiddenWriteScope,
    allowedFiles,
    forbiddenFiles,
    signals: { globalForbid, hasDeferred, positiveWrite, pureReviewSignal, hasAdvisory },
  };
}

export function detectReadOnlyConstraint(plainRequest) {
  return analyzeWriteIntent(plainRequest).readOnly;
}

export function selectPlaybookRoute(plainRequest) {
  const t = String(plainRequest || '').trim();
  if (detectReadOnlyConstraint(t)) return 'read-only-investigation';
  if (/回滚|撤回版本|暂停运行|紧急停止|rollback/i.test(t)) return 'safe-pause-or-rollback';
  const tPerf = t.replace(CASUAL_SLOW_PHRASE_RE, '');
  if (
    /卡顿|变慢|很慢|太慢|过慢|响应慢|加载慢|启动慢|速度慢|执行慢|运行慢|提速|延迟|内存|性能|benchmark|perf/i.test(tPerf)
  )
    return 'perf-hillclimb';
  if (/报错|出错|修复|修一下|故障|不对|异常|失败|崩溃|出来了两份|重复导出|又出来了|复发|bug|error|fail/i.test(t))
    return 'scientific-bugfix';
  if (/重构|拆分|清理架构|refactor/i.test(t)) return 'behavior-preserving-refactor';
  return /界面|排版|样式|对齐|按钮遮挡|布局|\b(?:ui|css)\b/i.test(t) ? 'visual-parity' : 'feature-delivery';
}

export function detectImpactedPlatforms(plainRequest, projectDir = '', options = {}) {
  const exp = Array.isArray(options?.platforms)
    ? options.platforms.map((p) => String(p || '').trim()).filter(Boolean)
    : [];
  if (exp.length) return [...new Set(exp)];
  const canon = (p) => {
    const s = String(p || '')
      .trim()
      .toLowerCase();
    return s === 'desktop' ? 'windows-desktop' : s;
  };
  if (projectDir && existsSync(resolve(projectDir))) {
    const root = resolve(projectDir);
    const plats = new Set(detectProjectRealPlatforms(root).map(canon).filter(Boolean));
    if (existsSync(join(root, '.git'))) {
      for (const [args, slice3] of [
        [['status', '--porcelain'], true],
        [['diff', '--name-only', 'HEAD'], false],
      ]) {
        try {
          const r = spawnSync('git', args, { cwd: root, encoding: 'utf8', windowsHide: true, timeout: 3000 });
          if (r.status === 0 && r.stdout)
            for (const l of r.stdout.split(/\r?\n/)) {
              const rel = (slice3 ? l.slice(3).trim().replace(/^"|"$/g, '').split(' -> ').pop() : l.trim()) || '';
              if (rel && !rel.startsWith('.audit/')) for (const p of detectPlatformsFromPath(rel)) plats.add(canon(p));
            }
        } catch {}
      }
    }
    if (plats.size) return [...plats];
    const hasCli = existsSync(join(root, 'bin')) || Boolean(safeReadJson(join(root, 'package.json'), null)?.bin);
    return hasCli ? ['cli'] : ['desktop-or-cli'];
  }
  const text = String(plainRequest || '');
  const detected = [];
  for (const [name, re] of [
    ['android', /安卓|android|\bapk\b/i],
    ['web', /网页版|网页端|网页|\bweb\b|\bh5\b|浏览器/i],
    ['ios', /\bios\b|iphone|ipad/i],
    ['windows-desktop', /windows|桌面版|电脑端|桌面端|desktop/i],
    ['macos', /macos|\bmac\b/i],
    ['linux', /\blinux\b/i],
    ['server', /服务端|后端|服务器|\bserver\b/i],
    ['cli', /命令行|\bcli\b/i],
  ])
    if (re.test(text)) detected.push(name);
  if (/(?:三端|全端|所有端|各端|多端|跨端)/i.test(text))
    for (const p of ['windows-desktop', 'android', 'web']) if (!detected.includes(p)) detected.push(p);
  return detected.length ? detected : ['desktop-or-cli'];
}

function nextTok(text, pos, stopQ, cutExt) {
  let i = pos;
  while (i < text.length && (text[i] === ' ' || text[i] === '\t')) i++;
  if (i >= text.length) return null;
  const ch = text[i];
  if (stopQ && ch === stopQ) return { stopped: true, end: i + 1 };
  if (/[\r\n，,。；;：:！!？?）)\]】》」]/.test(ch)) return null;
  if (ch === '"' || ch === "'") {
    const c = text.indexOf(ch, i + 1);
    return c < 0 || /[\r\n]/.test(text.slice(i + 1, c))
      ? { unclosed: true, val: text.slice(i), end: text.length }
      : { val: text.slice(i + 1, c), quoted: true, end: c + 1 };
  }
  if ('<[{'.includes(ch)) {
    const c = text.indexOf(ch === '<' ? '>' : ch === '[' ? ']' : '}', i + 1);
    if (c > i + 1 && !/[\r\n]/.test(text.slice(i, c)))
      return { val: text.slice(i, c + 1), placeholder: true, end: c + 1 };
  }
  let end = i;
  let iq = '';
  while (end < text.length) {
    const c = text[end];
    if (iq) {
      if (c === iq) iq = '';
      end++;
      continue;
    }
    if (
      (stopQ && c === stopQ) ||
      /[\s\r\n，,。；;：:！!？?）)\]】》」`《「]/.test(c) ||
      (!cutExt && end > i && /[\u3400-\u9fff]/.test(c))
    )
      break;
    if ((c === '"' || c === "'") && end > i && text[end - 1] === '=') {
      iq = c;
      end++;
      continue;
    }
    if (c === '"' || c === "'") break;
    end++;
  }
  if (end === i) return null;
  let val = text.slice(i, end);
  if (cutExt) {
    const em = /^(.*?\.(?:mjs|cjs|js|ts|py|sh|ps1|bat|cmd))(?=[\u3400-\u9fff]|$)/i.exec(val);
    if (em) {
      val = em[1];
      end = i + val.length;
    }
  }
  return { val, quoted: false, placeholder: isPlaceholder(val), end };
}

function parseEntryTail(text, startPos, stopQ) {
  const fixedArgs = [];
  const ioFlagSpec = {};
  const inlineOutputTargets = [];
  let pos = startPos;
  let subCnt = 0;
  const recIo = (isOut, flag, rawVal) => {
    ioFlagSpec[isOut ? 'outputFlag' : 'inputFlag'] = flag;
    if (rawVal && !isPlaceholder(rawVal)) {
      const r = normRel(rawVal);
      ioFlagSpec[isOut ? 'declaredOutputFile' : 'declaredInputFile'] = r;
      if (isOut && r && !r.startsWith('..') && !isAbsolute(r) && DATA_EXT_RE.test(r)) inlineOutputTargets.push(r);
    }
  };
  while (pos < text.length) {
    const tok = nextTok(text, pos, stopQ, false);
    if (!tok || tok.stopped || tok.unclosed) break;
    const val = tok.quoted ? tok.val : tok.val.replace(/^(--?[A-Za-z0-9._-]+)=(['"])(.*)\2$/, '$1=$3');
    if (!tok.quoted && /[\u3400-\u9fff]/.test(val) && !DATA_EXT_RE.test(val)) break;
    if (
      (!tok.quoted && val === '--') ||
      tok.placeholder ||
      isPlaceholder(val) ||
      (DATA_EXT_RE.test(val) && !val.startsWith('-'))
    ) {
      pos = tok.end;
      continue;
    }
    const eqIo = /^(--(?:input|in|file|src|from|output|out|dest|to)|-[io])=(.+)$/i.exec(val);
    if (eqIo) {
      recIo(/^--(?:output|out|dest|to)|^-o$/i.test(eqIo[1]), eqIo[1], eqIo[2].replace(/^['"]|['"]$/g, ''));
      pos = tok.end;
      continue;
    }
    if (/^(?:--input|--in|-i|--file|--src|--from|-f|--output|--out|-o|--dest|--to)$/i.test(val)) {
      const nx = nextTok(text, tok.end, stopQ, false);
      if (
        nx &&
        !nx.stopped &&
        !nx.unclosed &&
        (nx.placeholder || isPlaceholder(nx.val) || DATA_EXT_RE.test(nx.val) || /[\\/]/.test(nx.val))
      ) {
        recIo(/^(?:--output|--out|-o|--dest|--to)$/i.test(val), val, nx.placeholder ? '' : nx.val);
        pos = nx.end;
        continue;
      }
    }
    if (/^--[A-Za-z0-9][A-Za-z0-9._-]*(?:=.+)?$/.test(val) || /^-[A-Za-z0-9]$/.test(val)) {
      fixedArgs.push(val);
      pos = tok.end;
      if (!val.includes('=')) {
        const nx = nextTok(text, pos, stopQ, false);
        if (
          nx &&
          !nx.stopped &&
          !nx.unclosed &&
          !nx.placeholder &&
          !nx.val.startsWith('-') &&
          (nx.quoted ||
            /^\d+(?:\.\d+)?$/.test(nx.val) ||
            (/^--(?:mode|format|type|env|locale|lang|sep|delimiter|encoding|profile|target|channel|scope|level|filter|sort|order|field|key|column|limit|max|min|prefix|suffix|tag|preset|style|stage|schema|version|config)$/i.test(
              val,
            ) &&
              !/[\u3400-\u9fff]/.test(nx.val) &&
              !ENTRY_STOP.has(nx.val.toLowerCase()) &&
              !PROSE_VERBS.has(nx.val.toLowerCase()) &&
              /^[A-Za-z0-9_.:\/\\-]+$/.test(nx.val)))
        ) {
          fixedArgs.push(nx.val);
          pos = nx.end;
        }
      }
      continue;
    }
    if (
      !tok.quoted &&
      /^[A-Za-z][A-Za-z0-9:_-]{0,30}$/.test(val) &&
      !ENTRY_STOP.has(val.toLowerCase()) &&
      !/^(?:node(?:\.exe)?|tsx|python3?|py|npm|pnpm|yarn)$/i.test(val)
    ) {
      if ((!stopQ && PROSE_VERBS.has(val.toLowerCase())) || subCnt >= (stopQ ? 4 : 2)) break;
      fixedArgs.push(val);
      subCnt++;
      pos = tok.end;
      continue;
    }
    break;
  }
  return { fixedArgs, ioFlagSpec, inlineOutputTargets, endPos: pos };
}

function parseRunnerAt(text, rtRaw, pos0, stopQ, root) {
  const rn = String(rtRaw || '').toLowerCase();
  const runtime = rn.startsWith('node') ? 'node' : rn === 'tsx' ? 'tsx' : 'python';
  let pos = pos0;
  const runtimeArgs = [];
  let scriptRel = null;
  for (let s = 0; s < 8; s++) {
    const tok = nextTok(text, pos, stopQ, true);
    if (!tok || tok.stopped) return null;
    if (tok.unclosed) return { unparseable: true, rawSpec: `${runtime} ${tok.val}`.trim(), endPos: tok.end };
    if (!tok.quoted && tok.val.startsWith('-')) {
      runtimeArgs.push(tok.val);
      pos = tok.end;
      if (
        !tok.val.includes('=') &&
        /^(?:-r|--require|--import|--loader|--env-file|--conditions|-C|-e|--eval|-m)$/i.test(tok.val)
      ) {
        const av = nextTok(text, pos, stopQ, false);
        if (av && !av.stopped && !av.unclosed) {
          runtimeArgs.push(av.val);
          pos = av.end;
        }
      }
      continue;
    }
    if (SCRIPT_EXT_RE.test(tok.val)) {
      scriptRel = normRel(tok.val);
      pos = tok.end;
    } else if (runtime === 'node' || runtime === 'tsx') {
      const n = normRel(tok.val);
      const hit =
        root && n && !/^\d+(?:\.\d+)*$/.test(n)
          ? [n, `${n}.mjs`, `${n}.js`, `${n}.cjs`, `${n}.ts`, `${n}/index.mjs`, `${n}/index.js`]
              .map((c) => resolveSafePathInsideRoot(root, c))
              .find((r) => r.ok && safeIsFile(r.absPath))
          : null;
      if (hit) {
        scriptRel = hit.relPath;
        pos = tok.end;
      } else if (/[\\/]/.test(tok.val) || tok.val.startsWith('.')) {
        const tr = parseEntryTail(text, tok.end, stopQ);
        return {
          unparseable: true,
          rawSpec: [runtime, ...runtimeArgs, n, ...tr.fixedArgs].join(' '),
          unparseableReason: 'EXTENSIONLESS_SCRIPT_NOT_RESOLVED',
          endPos: tr.endPos,
        };
      }
    }
    break;
  }
  if (!scriptRel || TEST_FILE_RE.test(scriptRel)) return null;
  const tr = parseEntryTail(text, pos, stopQ);
  const inside = root ? resolveSafePathInsideRoot(root, scriptRel) : null;
  const normR = inside?.ok ? inside.relPath : scriptRel;
  return {
    rawSpec: [runtime, ...runtimeArgs, /\s/.test(normR) ? `"${normR}"` : normR, ...tr.fixedArgs]
      .filter(Boolean)
      .join(' '),
    kind: runtime === 'node' || runtime === 'tsx' ? 'node_script' : 'external_script',
    runtime,
    runtimeArgs,
    scriptRelPath: normR,
    fixedArgs: tr.fixedArgs,
    ioFlagSpec: tr.ioFlagSpec,
    inlineOutputTargets: tr.inlineOutputTargets,
    existsInProject: Boolean(inside?.ok && safeIsFile(inside.absPath)),
    pathOutOfBounds: Boolean(root && !inside?.ok),
    endPos: tr.endPos,
  };
}

export function extractDeclaredOutputTargets(plainRequest) {
  const text = scrubText(plainRequest).trim();
  if (!text) return [];
  const out = [];
  const seen = new Set();
  const ext = '(?:json|jsonl|txt|csv|tsv|md|xml|yaml|yml|html|out|log)';
  for (const m of text.matchAll(
    new RegExp(
      `(?:(?:输出到|写入到|写入|导出到|生成文件|生成|保存到|写至)|(?<![A-Za-z0-9_-])(?:output(?:\\s+file)?(?:\\s+to)?|write(?:\\s+to)?|save(?:\\s+to)?))\\s*(?:[\`"'《「]([^\`"'》」\\r\\n]+?\\.${ext})[\`"'》」]|([^\\s=\`"'《「》」，,。；;：:（）()\\[\\]【】]+?\\.${ext}))(?![A-Za-z0-9_.-])`,
      'gi',
    ),
  )) {
    const r = normRel(m[1] || m[2]);
    if (
      r &&
      !r.startsWith('=') &&
      !r.startsWith('..') &&
      !isAbsolute(r) &&
      !TEST_FILE_RE.test(r) &&
      !SOURCE_CODE_EXT_RE.test(r) &&
      !seen.has(r)
    ) {
      seen.add(r);
      out.push(r);
    }
  }
  return out;
}

export function extractDeclaredEntrypoints(plainRequest, projectDir = '') {
  const text = scrubText(plainRequest).trim();
  if (!text) return [];
  const root = projectDir ? resolve(projectDir) : '';
  const entries = [];
  const seen = new Set();
  const add = (it) => {
    const fa = Array.isArray(it.fixedArgs) ? [...it.fixedArgs] : [];
    const k = `${it.kind}::${it.scriptRelPath || it.rawSpec}::${fa.join('\0')}`;
    if (!seen.has(k)) {
      seen.add(k);
      entries.push({
        id: `ENTRY-${entries.length + 1}`,
        runtimeArgs: [],
        ...it,
        fixedArgs: fa,
        subcommandArgs: [...fa],
      });
    }
  };
  const unresolved = (rawSpec, reason) => ({
    rawSpec,
    kind: 'unresolved_command',
    runtime: 'unknown',
    scriptRelPath: null,
    fixedArgs: [],
    existsInProject: false,
    pathOutOfBounds: false,
    unparseableReason: reason,
  });
  for (const m of text.matchAll(
    /(?:^|[\s\u3400-\u9fff，,。；;：:（(\[【`"'「《、及与和])(node(?:\.exe)?|tsx|python3?|py)(?=[ \t])/gi,
  )) {
    const lc = m[0].length > m[1].length ? m[0][0] : '';
    const sq = lc === '`' || lc === '"' || lc === "'" ? lc : lc === '「' ? '」' : lc === '《' ? '》' : '';
    const p = parseRunnerAt(text, m[1], m.index + m[0].length, sq, root);
    if (!p) continue;
    if (p.unparseable) add(unresolved(p.rawSpec, p.unparseableReason || 'UNCLOSED_QUOTE_IN_ENTRYPOINT'));
    else {
      const { endPos: _, ...rest } = p;
      add(rest);
    }
  }
  for (const m of text.matchAll(
    /(?:^|[\s\u3400-\u9fff，,。；;：:（(\[【`"'「《、及与和])(npm\s+run\s+|pnpm\s+(?:run\s+)?|yarn\s+(?:run\s+)?)([A-Za-z0-9:_-]+)/gi,
  )) {
    const pm = m[1].trim().replace(/\s+/g, ' ');
    const name = m[2].trim();
    if (!name || /^(?:test|install|add|init|dlx|exec|create)$/i.test(name) || ENTRY_STOP.has(name.toLowerCase()))
      continue;
    const after = m.index + m[0].length;
    const dd = /^[ \t]+--[ \t]+/.exec(text.slice(after));
    const pt = dd
      ? parseEntryTail(text, after + dd[0].length, '')
      : { fixedArgs: [], ioFlagSpec: {}, inlineOutputTargets: [], endPos: after };
    let res = {
      kind: 'npm_script',
      runtime: pm.split(' ')[0].toLowerCase(),
      scriptRelPath: null,
      fixedArgs: pt.fixedArgs,
      ioFlagSpec: pt.ioFlagSpec,
      inlineOutputTargets: pt.inlineOutputTargets,
      existsInProject: false,
      pathOutOfBounds: false,
    };
    const cmdStr = root ? String(safeReadJson(join(root, 'package.json'), null)?.scripts?.[name] || '').trim() : '';
    if (cmdStr) {
      const ih = /^(node(?:\.exe)?|tsx|python3?|py)(?=[ \t])/i.exec(cmdStr);
      const ip = ih ? parseRunnerAt(cmdStr, ih[1], ih[0].length, '', root) : null;
      if (ip && !ip.unparseable)
        res = {
          kind: ip.kind,
          runtime: ip.runtime,
          runtimeArgs: ip.runtimeArgs || [],
          scriptRelPath: ip.scriptRelPath,
          fixedArgs: [...ip.fixedArgs, ...pt.fixedArgs],
          ioFlagSpec: { ...(ip.ioFlagSpec || {}), ...pt.ioFlagSpec },
          inlineOutputTargets: [...new Set([...(ip.inlineOutputTargets || []), ...pt.inlineOutputTargets])],
          existsInProject: ip.existsInProject,
          pathOutOfBounds: ip.pathOutOfBounds,
        };
      else res.existsInProject = true;
    }
    add({
      rawSpec: `${pm} ${name}${dd ? ` ${text.slice(after, pt.endPos).trim()}` : ''}`,
      npmScriptName: name,
      ...res,
    });
  }
  if (/(?:入口|命令行|\bcli\b|脚本|运行|执行|启动|entrypoint|command)/i.test(text)) {
    const tryBare = (rawRel, startIdx, endIdx) => {
      const rel = normRel(rawRel);
      if (!rel || TEST_FILE_RE.test(rel)) return;
      const before = text.slice(Math.max(0, startIdx - 24), startIdx);
      if (/(?:node(?:\.exe)?|tsx|python3?|py)(?:\s+--?[a-zA-Z0-9_-]+(?:=[^\s'"]+)?)*\s+$/i.test(before)) return;
      const inside = root ? resolveSafePathInsideRoot(root, rel) : null;
      const nRel = inside?.ok ? inside.relPath : rel;
      const tr = parseEntryTail(text, endIdx, '');
      if (entries.some((e) => e.scriptRelPath === nRel && (e.fixedArgs || []).join('\0') === tr.fixedArgs.join('\0')))
        return;
      const exists = Boolean(inside?.ok && safeIsFile(inside.absPath));
      const named = /(?:入口|命令行|\bcli\b|脚本|执行|运行|启动|命令|entrypoint)\s*[:：]?\s*$/i.test(before);
      const isExec =
        exists &&
        (/(?:^|\/)(?:bin|cli|scripts)\//i.test(nRel) ||
          (() => {
            try {
              return /^#!|\bprocess\.argv\b/.test(readFileSync(inside.absPath, 'utf8'));
            } catch {
              return false;
            }
          })());
      if (!(exists ? named || isExec : named)) return;
      const isJs = /\.(?:mjs|cjs|js|ts)$/i.test(nRel);
      add({
        rawSpec: (isJs ? ['node', nRel, ...tr.fixedArgs] : [nRel, ...tr.fixedArgs]).join(' '),
        kind: isJs ? 'node_script' : 'external_script',
        runtime: isJs ? 'node' : 'external',
        scriptRelPath: nRel,
        fixedArgs: tr.fixedArgs,
        ioFlagSpec: tr.ioFlagSpec,
        inlineOutputTargets: tr.inlineOutputTargets,
        existsInProject: exists,
        pathOutOfBounds: Boolean(root && !inside?.ok),
      });
    };
    for (const m of text.matchAll(/([`"'「《])([^`"'」》\r\n]+?\.(?:mjs|cjs|js|ts|py|sh|ps1|bat|cmd))([`"'」》])/gi))
      if (!/^(?:node(?:\.exe)?|tsx|python3?|py|npm|pnpm|yarn)\s+/i.test(m[2].trim()))
        tryBare(m[2], m.index, m.index + m[0].length);
    for (const m of text.matchAll(
      /(?:^|[\s，,。；;：:（(\[【、\u3400-\u9fff])((?:\.{0,2}[\\/])?[A-Za-z0-9_.\-/\\]+?\.(?:mjs|cjs|js|ts|py|sh|ps1|bat|cmd))(?=$|[\s，,。；;：:）)\]】`"'、及与和的]|[\u3400-\u9fff])/gi,
    ))
      tryBare(m[1], m.index + m[0].length - m[1].length, m.index + m[0].length);
  }
  if (!entries.length) {
    const um =
      /(?:现有)?(?:命令行入口|CLI\s*入口|入口命令|执行命令|运行命令)\s*[:：]?\s*(?:[`"'「《]([^`"'」》\r\n]{2,140})[`"'」》]|((?:\.{0,2}[\\/][^\s，,。；;]+)|(?:node(?:\.exe)?|tsx|python3?|py|bash|sh|pwsh|powershell|deno|bun|npm|pnpm|yarn)[ \t]+[^\r\n，,。；;]{1,100}|[a-z][a-z0-9_]*-[a-z0-9_-]{1,30}(?:[ \t]+--?[a-zA-Z0-9_-]+(?:=[^\s，,。；;]+)?)*))/i.exec(
        text,
      );
    const raw = (um?.[1] || um?.[2] || '').trim();
    if (raw && !/^[\u3400-\u9fff]+$/.test(raw)) add(unresolved(raw, 'UNRESOLVED_DECLARED_COMMAND'));
  }
  return entries;
}

export function splitClausesRespectingBrackets(text) {
  const src = String(text || '');
  const pairs = {
    '(': ')',
    '（': '）',
    '[': ']',
    '【': '】',
    '《': '》',
    '「': '」',
    '"': '"',
    "'": "'",
    '`': '`',
    '“': '”',
    '‘': '’',
  };
  const stack = [];
  const pieces = [];
  let buf = '';
  const flush = () => {
    const t = buf.trim();
    if (t.length >= 2) pieces.push(t);
    buf = '';
  };
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    const top = stack.length ? stack[stack.length - 1] : null;
    if (top && ch === top) {
      stack.pop();
      buf += ch;
      continue;
    }
    if (top === '"' || top === "'" || top === '`') {
      buf += ch === '\\' && i + 1 < src.length ? ch + src[++i] : ch;
      continue;
    }
    if (pairs[ch]) {
      stack.push(pairs[ch]);
      buf += ch;
      continue;
    }
    if (!stack.length) {
      if (/[，,。；;！!\n]/.test(ch)) {
        flush();
        continue;
      }
      const cm = /^(?:并且|同时|还要|以及|而且|并确保)/.exec(src.slice(i));
      if (cm) {
        flush();
        i += cm[0].length - 1;
        continue;
      }
    }
    buf += ch;
  }
  flush();
  return pieces;
}

const RO_SKIP_RE =
  /^(?:只(?:审核|审查|查|排查|看|找原因|排查原因)|先看看问题出在哪|先(?:别动手|不要改代码)|暂?时?不要写代码|禁止修改代码|任何文件都不要动|继续上次任务)$/i;

const ORIG_DATA_PAT =
  '(?:原(?:笔记|件|文件|来的数据|有数据|数据|输入|数组|列表)|源文件|原始[^\\n，,；;]{0,12}(?:数组|数据|文件|输入|列表))';

const IMMUT_VERB_PAT = '(?:(?:不|别|不要|不得|不能)(?:改动|修改|改变|改|动)|保留|保护|不变)';

const IMMUT_CLAUSE_RE = new RegExp(`${ORIG_DATA_PAT}.*${IMMUT_VERB_PAT}|${IMMUT_VERB_PAT}.*${ORIG_DATA_PAT}`, 'i');

const mkBound = (raw, op, inclusive, value, unit) => ({
  raw,
  op,
  inclusive,
  value,
  unit: String(unit || '').trim() || null,
  outOfBoundsOutcome: 'reject_or_falsy',
  inBoundsOutcome: 'allow_or_truthy',
});

const parseNumericBoundSpec = (raw, opW, valS, unitS, inv = false) => {
  const value = Number(valS);
  if (!Number.isFinite(value)) return null;
  const w = String(opW || '')
    .trim()
    .toLowerCase();
  const isMin = /^(?:最小|最少|不少于|至少|下限|>=|min|minimum|at\s+least)$/.test(w);
  const isGt = /^(?:大于|超过|高于|>|greater\s+than|more\s+than|over|above)$/.test(w);
  const isLt = /^(?:小于|低于|少于|不足|<|less\s+than|under|below)$/.test(w);
  return mkBound(
    raw,
    isMin ? 'min' : isGt ? (inv ? 'max' : 'gt') : isLt ? (inv ? 'min' : 'lt') : 'max',
    isMin || (!isGt && !isLt) || inv,
    value,
    unitS,
  );
};

const parseBoundaryConstraint = (seg) => {
  const s = scrubText(seg).trim();
  const nm =
    /^(最大|最小|最多|最少|不超过|不少于|至少|小于|大于|上限|下限|限制(?:在|为)?|<=|>=|<|>|max(?:imum)?|min(?:imum)?)\s*(\d+(?:\.\d+)?)\s*([KMGT]?i?B|ms|s|秒|分钟|小时|个|条|次|行|px|%)?$/i.exec(
      s,
    );
  const bound = nm && parseNumericBoundSpec(s, nm[1], nm[2], nm[3], false);
  if (bound) return { kind: 'numericBound', bound };
  if (/^(?:不要动|别动|不要改|别改|不动|不改|不得改动|不要改动|不影响)/i.test(s))
    return {
      kind: 'noTouchScope',
      scope: {
        raw: s,
        target: /(?:其他|其它)?模块|其余部分|别处/.test(s)
          ? 'other_modules'
          : /风格|格式|排版|注释/.test(s)
            ? 'code_style'
            : 'other',
      },
    };
  return null;
};

const PRECISION_CLAUSE_RE = /^(?:结果)?(?:精确到分|保留\s*[2两]\s*位小数|四舍五入到分)$/i;

export function extractVerifiableRequirements(
  plainRequest,
  route,
  platforms,
  declaredEntrypoints = null,
  declaredOutputTargets = null,
) {
  const clean = scrubText(plainRequest).trim();
  if (!clean) return [];
  const eps = Array.isArray(declaredEntrypoints) ? declaredEntrypoints : extractDeclaredEntrypoints(clean);
  const outs = Array.isArray(declaredOutputTargets) ? declaredOutputTargets : extractDeclaredOutputTargets(clean);
  const rawPieces = splitClausesRespectingBrackets(clean);
  const intentForReqs = analyzeWriteIntent(clean);
  const hasScopedWrite = intentForReqs.allowedWriteScope.length > 0 || intentForReqs.allowedFiles.length > 0;
  const boundaryPairs = [];
  const filtered = [];
  for (const seg of rawPieces) {
    const t = seg.trim();
    if (RO_SKIP_RE.test(t) || CHITCHAT_CLAUSE_RE.test(t)) continue;
    if (hasScopedWrite && WRITE_SCOPE_FORBID_CLAUSE_RE.test(t)) continue;
    if (PRECISION_CLAUSE_RE.test(t)) {
      boundaryPairs.push({
        attachIdx: Math.max(0, filtered.length - 1),
        parsed: { kind: 'precision', value: 'cent', raw: t },
      });
      continue;
    }
    if (NON_REQ_BOUNDARY_CLAUSE_RE.test(t)) {
      const parsed = parseBoundaryConstraint(t);
      if (parsed) boundaryPairs.push({ attachIdx: Math.max(0, filtered.length - 1), parsed });
      continue;
    }
    filtered.push(seg);
  }
  const droppedScopeHead = hasScopedWrite && filtered.length >= 2 && isPureWriteScopeHeadClause(filtered[0].trim());
  const postScopeFiltered = droppedScopeHead ? filtered.slice(1) : filtered;
  const isHeader = (s) => {
    if (
      !/^(?:修复|修改|改进|优化|调整|开发|实现|新增|创建|补齐|处理|只审核|审核|检查)/.test(s) ||
      /(?:过滤|空标题|空白|重复|原笔记|原件|原数据|保留|不改动|不得改动)/.test(s)
    )
      return false;
    let r = s.replace(/\\/g, '/');
    for (const e of eps) {
      if (e.rawSpec) r = r.split(e.rawSpec.replace(/\\/g, '/')).join(' ');
      if (e.scriptRelPath) r = r.split(e.scriptRelPath).join(' ');
    }
    for (const o of outs) r = r.split(String(o).replace(/\\/g, '/')).join(' ');
    return !r
      .replace(
        /(?:修[复改]|改进|优化|调整|开发|实现|新增|创建|补齐|处理|只?审核|检查|现有|当前|本地|命令行版?|入口|脚本|运行|执行|(?:写|输|导)[入出]?到?|保存到?|生成(?:文件)?|文件|功能|逻辑|模块|问题|流程|数据|笔记|记录|清单|标题|标签|条目|内容|结果|数组|文本|文档|工具库|清理|安卓|网页[版端]?|电脑端|桌面[版端]|服务端|后端|[三全]端|[的和与及并]|\b(?:node(?:\.exe)?|cli|export|output|fix)\b)/gi,
        '',
      )
      .replace(/[\s，,。；;：:（）()\[\]【】`"'《》「」<>、._\-/\\]+/g, '').length;
  };
  const droppedHeader = droppedScopeHead || (postScopeFiltered.length >= 2 && isHeader(postScopeFiltered[0]));
  const clauses =
    postScopeFiltered.length >= 2 && isHeader(postScopeFiltered[0]) ? postScopeFiltered.slice(1) : postScopeFiltered;
  const mkReq = (clause, kind, impactedPlatforms, isDef, extra) => ({
    id: `REQ-${reqs.length + 1}`,
    clause,
    kind,
    impactedPlatforms,
    status: isDef ? 'DEFERRED' : 'PENDING',
    ...(isDef && { deferredReason: '分期延后', deferredPhase: 'phase-2' }),
    ...extra,
  });
  const reqs = [];
  if (hasScopedWrite && (!clauses.length || (clauses.length === 1 && isPureWriteScopeHeadClause(clauses[0].trim()))))
    return [
      mkReq(clean, 'write_scope_change', [...platforms], false, {
        satisfactionCriteria: `仅在允许范围(${[...intentForReqs.allowedWriteScope, ...intentForReqs.allowedFiles].join(',')})内变更`,
        forbiddenBehavior:
          intentForReqs.forbiddenWriteScope.length || intentForReqs.forbiddenFiles.length
            ? `禁改动(${[...intentForReqs.forbiddenWriteScope, ...intentForReqs.forbiddenFiles].join(',')})`
            : null,
        verificationMethod: 'write_scope_diff_check',
      }),
    ];
  if (!clauses.length && route === 'read-only-investigation')
    return [
      mkReq(clean, 'read_only_investigation', [...platforms], false, {
        satisfactionCriteria: '只读定位并输出证据，源码零变化',
        forbiddenBehavior: '严禁修改原项目文件',
        verificationMethod: 'source_hash_zero_diff',
      }),
    ];
  for (const seg of clauses) {
    const cl = scrubText(seg).trim();
    if (RO_SKIP_RE.test(cl)) continue;
    const segRaw = detectImpactedPlatforms(cl, '').filter((p) => p !== 'desktop-or-cli');
    const inC = segRaw.filter((p) => Array.isArray(platforms) && platforms.includes(p));
    const isImmut = IMMUT_CLAUSE_RE.test(cl);
    const isDup = !isImmut && /(?:重复|两份|多份|多次生成|重复导出|重复提交)/i.test(cl);
    const isFilt =
      !isImmut && !isDup && /(?:过滤|空标题|空白|拒绝|拦截|不能|禁止|不得|别|不要|排除|校验|防止)/i.test(cl);
    reqs.push(
      mkReq(
        cl,
        isImmut
          ? 'immutability_preserve_data'
          : isDup
            ? 'idempotency_no_duplicate'
            : isFilt
              ? 'filter_or_constraint'
              : 'functional_goal',
        inC.length ? inC : segRaw.length ? segRaw : [...platforms],
        DEFERRED_PHASE_RE.test(cl),
        {
          satisfactionCriteria: `满足「${cl}」`,
          forbiddenBehavior:
            isImmut || isDup || (isFilt && /(?:不能|禁止|不得|别|不要)/.test(cl)) ? `禁违反「${cl}」` : null,
          verificationMethod: isImmut
            ? 'before_after_content_hash_comparison'
            : isDup
              ? 'artifact_count_and_repeat_trigger_check'
              : isFilt
                ? 'positive_and_negative_io_assertion'
                : 'real_entry_readback_assertion',
        },
      ),
    );
  }
  if (!reqs.length)
    reqs.push(
      mkReq(clean, 'functional_goal', [...platforms], DEFERRED_PHASE_RE.test(clean), {
        satisfactionCriteria: `达成「${clean}」`,
        forbiddenBehavior: null,
        verificationMethod: 'real_entry_readback_assertion',
      }),
    );
  if (boundaryPairs.length && reqs.length) {
    for (const { attachIdx, parsed } of boundaryPairs) {
      const t = reqs[Math.min(reqs.length - 1, Math.max(0, droppedHeader ? attachIdx - 1 : attachIdx))];
      const c = (t.constraints ||= { numericBounds: [], noTouchScopes: [], rawClauses: [] });
      if (parsed.kind === 'numericBound') (c.numericBounds.push(parsed.bound), c.rawClauses.push(parsed.bound.raw));
      else if (parsed.kind === 'precision') ((c.precision = parsed.value), c.rawClauses.push(parsed.raw));
      else (c.noTouchScopes.push(parsed.scope), c.rawClauses.push(parsed.scope.raw));
    }
  }
  for (const r of reqs) {
    const sem = analyzeRequirementClauseSemantics(r);
    const bounds = dedupeBounds(r.constraints?.numericBounds, sem.numericBounds);
    if (
      sem.isBlank ||
      sem.structuredRule?.expectedOutcome ||
      sem.paramRole ||
      bounds.length ||
      r.constraints?.noTouchScopes?.length
    ) {
      r.expectationSpec = {
        inputCondition: sem.isBlank ? 'empty_or_blank' : bounds.length ? 'numeric_bound' : r.kind,
        paramRole: sem.paramRole?.role || null,
        expectedOutcome: sem.structuredRule?.expectedOutcome || null,
        numericBounds: bounds,
        noTouchScopes: r.constraints?.noTouchScopes || [],
      };
    }
  }
  return reqs;
}

export const dedupeBounds = (a = [], b = []) => {
  const [out, seen] = [[], new Set()];
  for (const x of [...(a || []), ...(b || [])]) {
    if (!x) continue;
    const k = `${x.op}:${x.inclusive}:${x.value}:${String(x.unit || '').toLowerCase()}`;
    if (!seen.has(k)) (seen.add(k), out.push(x));
  }
  return out;
};

export const PARAM_ROLE_ALIASES = Object.fromEntries(
  [
    'password:password passwd pwd pass secret passphrase 密码 口令',
    'username:username user uname account acct loginname 用户名 账号 账户',
    'email:email mail 邮箱 邮件',
    'phone:phone mobile tel telephone 手机号 手机 电话',
    'title:title heading subject 标题',
    'name:name fullname nickname 名称 姓名 名字',
    'token:token apikey key 令牌 密钥',
    'path:path filepath file dir 路径 文件',
    'url:url uri link href 链接 网址',
    'content:content body text message msg 内容 正文 文本',
    'tag:tag tags label 标签',
    'id:id uid userid 编号',
  ].map((l) => {
    const [k, v] = l.split(':');
    return [k, v.split(' ')];
  }),
);

const ROLE_CN = Object.values(PARAM_ROLE_ALIASES)
  .flat()
  .filter((w) => /[^\x00-\x7f]/.test(w))
  .join('|');

const ROLE_RE1 = new RegExp(`空(${ROLE_CN})`);

const ROLE_RE2 = new RegExp(`(${ROLE_CN})\\s*(?:为空|不能(?:为空|空)|不得为空|空白|空值|缺失)`);

function resolveParamRoleInfo(rawWord) {
  const w = String(rawWord || '')
    .trim()
    .toLowerCase();
  if (!w || /^(?:值|输入|参数|项|行|串|白|值校验|字段)$/.test(w)) return null;
  for (const [role, aliases] of Object.entries(PARAM_ROLE_ALIASES)) {
    if (aliases.some((a) => a === w || w.includes(a))) return { role, aliases };
  }
  return /^[a-z_][a-z0-9_]{1,24}$/i.test(w) ? { role: w, aliases: [w] } : null;
}

const UNIT_P = '([KMGT]?i?B|ms|s|秒|分钟|小时|个|条|次|行|px|%)?';

const NV_P = `(\\d+(?:\\.\\d+)?|零)\\s*${UNIT_P}`;

const normBoundNum = (v) => (v === '零' ? '0' : v);

const INV_BOUND_RE = new RegExp(
  `(超过|大于|高于|少于|低于|小于)\\s*${NV_P}[^，,。；;\\n]{0,14}(?:必须|应该|应当|应|要|需|一律)?\\s*(?:拒绝|拦截|失败|报错|抛错|不允许|返回\\s*false|return\\s+false)`,
  'gi',
);

const DIR_BOUND_RE = new RegExp(
  `(最大|最小|最多|最少|不超过|不少于|至少|上限|下限|限制(?:在|为)?|<=|>=|\\bmax(?:imum)?\\b|\\bmin(?:imum)?\\b)\\s*${NV_P}`,
  'gi',
);

const RANGE_BOUND_RE = new RegExp(
  `(?:(?:在|介于|范围[为在]?|限制[为在]?|\\bbetween\\b)\\s*${NV_P}\\s*(?:到|至|~|～|-|—|\\band\\b|\\bto\\b)\\s*${NV_P}|${NV_P}\\s*(?:到|至|~|～)\\s*${NV_P})(?:\\s*[（(]([^）)]{0,12})[）)])?`,
  'gi',
);

function extractInlineNumericBounds(clause) {
  const ranges = [];
  for (const m of clause.matchAll(RANGE_BOUND_RE)) {
    const [v1, u1, v2, u2] = m[1] !== undefined ? [m[1], m[2], m[3], m[4]] : [m[5], m[6], m[7], m[8]];
    const [n1, n2] = [Number(normBoundNum(v1)), Number(normBoundNum(v2))];
    if (!Number.isFinite(n1) || !Number.isFinite(n2) || n2 < n1) continue;
    const exc = /不含边界|开区间|exclusive/i.test(
      `${m[9] || ''} ${clause.slice(m.index + m[0].length, m.index + m[0].length + 12)}`,
    );
    ranges.push(
      mkBound(m[0].trim(), exc ? 'gt' : 'min', !exc, n1, u1 || u2),
      mkBound(m[0].trim(), exc ? 'lt' : 'max', !exc, n2, u2 || u1),
    );
  }
  return dedupeBounds(
    ranges,
    [
      [INV_BOUND_RE, true],
      [DIR_BOUND_RE, false],
    ].flatMap(([re, inv]) =>
      [...clause.matchAll(re)].map((m) => parseNumericBoundSpec(m[0].trim(), m[1], normBoundNum(m[2]), m[3], inv)),
    ),
  );
}

export function analyzeRequirementClauseSemantics(req) {
  const clause = String(req?.clause || '').trim();
  const isImmut =
    req?.kind === 'immutability_preserve_data' ||
    (/(?:不改动|不能改动|不得改动|不能修改|不得修改|不改变|不能改变).*(?:原|输入)/.test(clause) &&
      !/(?:输出|返回).*0\s*冲突/.test(clause));
  const isBlank =
    (req?.kind === 'filter_or_constraint' || /空密码|空用户名|空值|空白/.test(clause)) && BLANK_CLAUSE_RE.test(clause);
  const isDedup =
    req?.kind === 'idempotency_no_duplicate' || /(?:去重|唯一|重复|unique|dedup|deduplicate)/i.test(clause);
  const preserveOrder =
    isDedup &&
    /(?:保留原顺序|保持原顺序|保持顺序|保留顺序|保序|首次出现顺序|preserve\s+order|keep\s+order)/i.test(clause);
  const sortOrder = /升序|从小到大|递增|\bsortAsc\b|\bascending\b/i.test(clause)
    ? 'asc'
    : /降序|从大到小|递减|\bsortDesc\b|\bdescending\b/i.test(clause)
      ? 'desc'
      : null;
  const isOrder =
    /^(?:保持原顺序|保持原有顺序|保持顺序|按原顺序|原顺序输出|顺序不变|保留原序|keep\s+order|preserve\s+order)$/i.test(
      clause,
    );
  const cleaned = clause
    .replace(/^\s*(?:\d{1,2}\s*[.、)）]\s*)+/, '')
    .replace(
      /(?:重复出现|连续出现|出现|重复|重试|尝试|修改|改动|改了|点击|按下?|触发|运行|执行|跑)\s*\d+\s*(?:遍|次|回|轮|步|个问题|条|项)/g,
      ' ',
    )
    .replace(/第\s*\d+\s*(?:步|阶段|期|版|轮|次|条|项)/g, ' ');
  const numericAnchors = [
    ...new Set([...cleaned.matchAll(/\d+(?:\.\d+)?/g)].map((m) => Number(m[0])).filter(Number.isFinite)),
  ];
  const pct = /(?:扣除|扣减|减去|减免|税额|手续费|折扣)\s*(\d+(?:\.\d+)?)\s*(?:%|％)/.exec(clause);
  const zheCn = !pct && /(?:打\s*)?([一二三四五六七八九])([一二三四五六七八九五])?\s*折/.exec(clause);
  const zheNum = !pct && !zheCn && /(?:打\s*)?(\d+(?:\.\d+)?)\s*折/.exec(clause);
  const add =
    !pct &&
    !zheCn &&
    !zheNum &&
    !/半价/.test(clause) &&
    /(?:遗漏|漏加|加上|加收|增加)[^\d]{0,8}(\d+(?:\.\d+)?)/.exec(clause);
  const cnVal = (c) => '零一二三四五六七八九'.indexOf(c === '两' ? '二' : c);
  let expectedOutcome =
    pct && +pct[1] > 0 && +pct[1] < 100
      ? { kind: 'multiply_ratio', ratio: 1 - +pct[1] / 100 }
      : zheCn
        ? {
            kind: 'multiply_ratio',
            ratio: zheCn[2] ? (cnVal(zheCn[1]) * 10 + cnVal(zheCn[2])) / 100 : cnVal(zheCn[1]) / 10,
          }
        : zheNum && +zheNum[1] > 0 && +zheNum[1] < 100
          ? { kind: 'multiply_ratio', ratio: +zheNum[1] < 10 ? +zheNum[1] / 10 : +zheNum[1] / 100 }
          : !pct && /半价/.test(clause)
            ? { kind: 'multiply_ratio', ratio: 0.5 }
            : add
              ? { kind: 'add_fixed', delta: +add[1] }
              : null;
  if (!expectedOutcome) {
    const ah = [
      ['square', 1, /(?:的\s*平方|平方值?|\bsquare\s+of\b)/i],
      ['cube', 1, /(?:的\s*立方|立方值?|\bcube\s+of\b)/i],
      [
        'add',
        2,
        /(?:两(?:个)?数(?:字)?(?:的)?(?:相加(?:的和)?|之和|求和|和)|相加(?:的和)?|第一(?:个)?(?:数|参数)?\s*(?:加|加上|\+)\s*第二(?:个)?(?:数|参数)?|\b(?:sum\s+of\s+two|add\s+two)\b)/i,
      ],
      [
        'sub',
        2,
        /(?:两(?:个)?数(?:字)?(?:的)?(?:相减(?:的差)?|之差|差)|相减(?:的差)?|第一(?:个)?(?:数|参数)?\s*(?:减|减去|-)\s*第二(?:个)?(?:数|参数)?|\b(?:difference\s+of\s+two|first\s+minus\s+second)\b)/i,
      ],
      [
        'mul',
        2,
        /(?:两(?:个)?数(?:字)?(?:的)?(?:相乘(?:的积)?|之积|乘积)|相乘(?:的积)?|第一(?:个)?(?:数|参数)?\s*(?:乘|乘以|\*)\s*第二(?:个)?(?:数|参数)?|\bproduct\s+of\s+two\b)/i,
      ],
      [
        'div',
        2,
        /(?:两(?:个)?数(?:字)?(?:的)?(?:相除(?:的商)?|之商|商)|第一(?:个)?(?:数|参数)?\s*(?:除|除以|\/)\s*第二(?:个)?(?:数|参数)?|\bfirst\s+divided\s+by\s+second\b)/i,
      ],
    ].find(([, , re]) => re.test(clause));
    if (ah) expectedOutcome = { kind: 'arithmetic', op: ah[0], arity: ah[1] };
  }
  const hasExplicitBoolOrReject =
    /(?:返回|输出|结果[为是]|return(?:s)?|yield(?:s)?)\s*`?(?:true|false|null|undefined|none)`?/i.test(clause) ||
    /(?:拒绝|拦截|允许|放行|通过|失败|抛[出错]|报错)/i.test(clause);
  const numericPredicate = hasExplicitBoolOrReject
    ? [
        ['even', /(?:^|[\s，,。；;：:当若输入参数数字为是])偶数|\beven\b/i],
        ['odd', /(?:^|[\s，,。；;：:当若输入参数数字为是])奇数|\bodd\b/i],
        ['positive', /(?:^|[\s，,。；;：:当若输入参数数字为是])正数|\bpositive\b/i],
        ['negative', /(?:^|[\s，,。；;：:当若输入参数数字为是])负数|\bnegative\b/i],
        ['zero', /(?:^|[\s，,。；;：:当若输入参数数字为是等于])(?:为\s*0|等于\s*0|零时?)|\bzero\b/i],
      ].find(([, re]) => re.test(clause))?.[0] || null
    : null;
  const isUnconditionalOutcome =
    /(?:无论|不管|恒|始终|总是|一律|任意输入|所有输入|\balways\b|\bregardless\b|\bfor\s+any\s+input\b)/i.test(clause);
  if (!expectedOutcome) {
    const bm =
      /(?:必须|应[该当]?|要|需要?|一律|直接|must|should)?\s*(?:返回|输出|结果[为是]|return(?:s)?|yield(?:s)?)\s*`?(true|false|null|undefined|none)`?(?=$|[\s，,。；;）)])/i.exec(
        clause,
      );
    if (bm) {
      const v = bm[1].toLowerCase();
      expectedOutcome =
        v === 'true' || v === 'false' ? { kind: 'boolean', value: v === 'true' } : { kind: 'nullish', value: v };
    } else if (/(?:抛[出错]|报错|异常|\b(?:throws?|rejects?|raises?)\b)/i.test(clause))
      expectedOutcome = { kind: 'throws' };
    else if (/(?:过滤|剔除|去[除掉]|移除|跳过|忽略|\b(?:filter|remove|strip|drop)\b)/i.test(clause))
      expectedOutcome = { kind: 'filter_out' };
    else if (
      /(?:拒绝|拦截|禁止|不(?:通过|允许)|不得(?:登录|通过|允许|上传|提交)|失败|\b(?:deny|refuse|forbid|fail)\b)/i.test(
        clause,
      )
    )
      expectedOutcome = { kind: 'reject_or_falsy' };
    else if (/(?:允许|放行|通过|成功|\b(?:allow|accept|succeed)\b)/i.test(clause))
      expectedOutcome = { kind: 'allow_or_truthy' };
  }
  const roleM =
    ROLE_RE1.exec(clause) ||
    ROLE_RE2.exec(clause) ||
    /\b(?:empty|blank|missing|null)\s+([a-z_]\w*)\b/i.exec(clause) ||
    /\b([a-z_]\w*)\s+(?:is\s+)?(?:empty|blank|missing|null)\b/i.exec(clause);
  const paramRole = roleM ? resolveParamRoleInfo(roleM[1]) : null;
  const numericBounds = extractInlineNumericBounds(clause);
  const precision = /精确到分|保留\s*[2两]\s*位小数|四舍五入到分/.test(clause)
    ? 'cent'
    : req?.constraints?.precision || null;
  return {
    isCleaningOrthogonal: isImmut || isBlank || isDedup || isOrder,
    isImmut,
    isBlank,
    isDedup,
    preserveOrder,
    sortOrder,
    isOrder,
    numericPredicate,
    isUnconditionalOutcome,
    numericAnchors,
    numericBounds,
    precision,
    paramRole,
    ruleDimensions: /(?:<=?\s*0|为\s*0|负数|非正|零或负)/.test(clause) ? [{ type: 'zero_or_negative_guard' }] : [],
    structuredRule: { expectedOutcome, paramRole, numericBounds, precision, numericPredicate, isUnconditionalOutcome },
  };
}

function buildExamples(route, platforms, reqs) {
  const isRo = route === 'read-only-investigation';
  const pos = [isRo ? `只读分析(${platforms.join('/')})源码零改动` : `在(${platforms.join('/')})实测合法输入`];
  const neg = [isRo ? '禁改原项目文件' : '拦截非法/空值且原数据零损坏'];
  for (const r of reqs) {
    if (r.kind === 'read_only_investigation') continue;
    pos.push(`正例(${r.id})：${r.clause}`);
    if (r.kind !== 'functional_goal') neg.push(`反例(${r.id})：拦截违反「${r.clause}」`);
  }
  return { positive: pos, negative: neg };
}

function resolveSnapRootFromAuditDir(auditDir) {
  if (!auditDir) return '';
  const abs = resolve(auditDir);
  return basename(abs).toLowerCase() === '.audit' ? dirname(abs) : '';
}

function persistContract(auditDir, taskId, contract) {
  mkdirSync(auditDir, { recursive: true });
  const snapRoot = resolveSnapRootFromAuditDir(auditDir);
  const jsonPath = join(auditDir, `contract-${taskId}.json`);
  const mdPath = join(auditDir, `contract-${taskId}.md`);
  writeProtectedAuditFile(snapRoot, jsonPath, contract, { isJson: true });
  const md = [
    `# 一页验收单：${contract.taskId} (rev ${contract.revision || 1})`,
    `- 需求：${contract.plainRequest}`,
    `- 剧本：\`${contract.selectedPlaybook}\` (ro:${contract.readOnly ? 1 : 0})`,
    `- 平台：${contract.impactedPlatforms.join(', ')}`,
    '## 需求',
    ...(contract.requirements || []).map(
      (r) => `- ${r.id} [${r.kind}${r.status === 'DEFERRED' ? `/${r.deferredPhase || 'phase-2'}` : ''}]：${r.clause}`,
    ),
    '## 禁止',
    ...(contract.forbiddenActions || []).map((x) => `- ${x}`),
  ].join('\n');
  writeProtectedAuditFile(snapRoot, mdPath, `${md}\n`, { isJson: false });
  return { jsonPath, mdPath };
}

function supersedeVerifyPasses(dirs, taskId, nextRev, nowIso, prevHashes = []) {
  const hashes = [...prevHashes];
  for (const d of dirs) {
    const vp = join(d, `verify-pass-${taskId}.json`);
    if (!existsSync(vp)) continue;
    const sha = sha256File(vp);
    if (sha && !hashes.includes(sha)) hashes.push(sha);
    try {
      writeSignedVerifyPassFile(
        vp,
        {
          ...JSON.parse(readFileSync(vp, 'utf8')),
          supersededByContractRevision: nextRev,
          supersededAt: nowIso,
          validForCurrentContract: false,
        },
        resolveSnapRootFromAuditDir(d),
      );
    } catch {}
  }
  return hashes;
}

const RO_FORBID_MSG = '只读审计约束：禁改源码';

const buildContractForbid = (reqs, extra, readOnly) => {
  const base = [...new Set([...reqs.map((r) => r.forbiddenBehavior).filter(Boolean), ...extra])];
  if (readOnly && !base.some((x) => /只读审计约束/.test(x))) base.unshift(RO_FORBID_MSG);
  return base;
};

const SAFE_TASK_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;

export function assertSafeTaskId(taskId) {
  const s = String(taskId ?? '').trim();
  if (!s || s.includes('..') || !SAFE_TASK_ID_RE.test(s)) {
    throw new Error(`INVALID_TASK_ID:${s.slice(0, 48)}`);
  }
  return s;
}

export function generateOnePageContract({
  projectDir,
  taskId = `task-${Date.now()}`,
  plainRequest,
  platforms,
  positiveCases = [],
  negativeCases = [],
  forbidden,
  amend = false,
  readOnly: forceReadOnly = false,
  writable = false,
  eventId = '',
}) {
  if (!projectDir || !String(projectDir).trim()) throw new Error('INTAKE_MISSING_PROJECT_DIR');
  if (Boolean(forceReadOnly) && Boolean(writable))
    throw new Error('CONFLICTING_WRITE_MODE_FLAGS:--read-only,--writable');
  taskId = assertSafeTaskId(taskId);
  const reqText = String(plainRequest || '').trim();
  if (!reqText) throw new Error('INTAKE_MISSING_PLAIN_REQUEST');
  const root = resolve(projectDir);
  const existing = findExistingContract(root, taskId);
  if (existing) {
    if (amend)
      return amendOnePageContract({
        projectDir: root,
        taskId,
        additionalRequest: reqText,
        platforms,
        positiveCases,
        negativeCases,
        forbidden,
        readOnly: Boolean(forceReadOnly),
        writable: Boolean(writable),
        eventId,
      });
    throw new Error(`CONTRACT_ALREADY_EXISTS:${taskId}:rev${existing.contract.revision || 1}`);
  }
  const intent = analyzeWriteIntent(reqText);
  const readOnly = forceReadOnly ? true : writable ? false : intent.readOnly;
  const route = readOnly ? 'read-only-investigation' : selectPlaybookRoute(reqText);
  const resolvedPlats =
    Array.isArray(platforms) && platforms.length ? [...new Set(platforms)] : detectImpactedPlatforms(reqText, root);
  const declaredEps = extractDeclaredEntrypoints(reqText, root);
  const declaredOuts = [
    ...new Set([...extractDeclaredOutputTargets(reqText), ...declaredEps.flatMap((e) => e.inlineOutputTargets || [])]),
  ];
  const reqs = extractVerifiableRequirements(reqText, route, resolvedPlats, declaredEps, declaredOuts);
  const ex = buildExamples(route, resolvedPlats, reqs);
  const defForb = ['不得擅自增设用户操作/开关/等待', '未授权禁发生产', '禁破坏数据', '禁跳测伪证'];
  const baseForb = buildContractForbid(
    reqs,
    Array.isArray(forbidden) && forbidden.length ? forbidden : defForb,
    readOnly,
  );
  const snapBefore = collectProjectSourceHashes(root);
  const preExistingDirtyFiles = [];
  if (existsSync(join(root, '.git'))) {
    try {
      const gr = spawnSync(
        'git',
        ['-C', root, '-c', 'core.quotepath=false', 'status', '--porcelain', '--untracked-files=all'],
        {
          cwd: root,
          encoding: 'utf8',
          windowsHide: true,
          timeout: 3000,
        },
      );
      if (gr.status === 0 && gr.stdout) {
        for (const line of gr.stdout.split(/\r?\n/)) {
          if (!line.trim()) continue;
          const body = line.slice(3).trim();
          const rel = normRelPosix(body.includes(' -> ') ? body.split(' -> ').pop() : body);
          if (rel && rel !== '.audit' && !rel.startsWith('.audit/')) preExistingDirtyFiles.push(rel);
        }
      }
    } catch {}
  }
  const auditDir = resolveStudioAuditDir(root, readOnly);
  const nowIso = new Date().toISOString();
  const cleanReq = scrubText(reqText);
  const eid = String(eventId || '').trim();
  const initEv = eid
    ? {
        [eid]: {
          eventId: eid,
          revision: 1,
          at: nowIso,
          contentHash: sha256Text(
            JSON.stringify({ request: cleanReq, readOnly: Boolean(forceReadOnly), writable: Boolean(writable) }),
          ),
          request: cleanReq,
          readOnlyFlag: Boolean(forceReadOnly),
          writableFlag: Boolean(writable),
          resultingReadOnly: readOnly,
          authEpochAtApply: 1,
        },
      }
    : {};
  const contract = {
    schema: 4,
    revision: 1,
    authorizationEpoch: 1,
    taskId,
    createdAt: nowIso,
    updatedAt: nowIso,
    plainRequest: cleanReq,
    requestHistory: [{ revision: 1, at: nowIso, request: cleanReq, eventId: eid || null }],
    appliedEventIds: eid ? [eid] : [],
    appliedEvents: initEv,
    selectedPlaybook: route,
    readOnly,
    ...(intent.allowedWriteScope.length ||
    intent.forbiddenWriteScope.length ||
    intent.allowedFiles.length ||
    intent.forbiddenFiles.length
      ? {
          writeScope: {
            allowed: intent.allowedWriteScope,
            forbidden: intent.forbiddenWriteScope,
            ...(intent.allowedFiles.length ? { allowedFiles: intent.allowedFiles } : {}),
            ...(intent.forbiddenFiles.length ? { forbiddenFiles: intent.forbiddenFiles } : {}),
          },
        }
      : {}),
    auditDir,
    declaredEntrypoints: declaredEps,
    declaredOutputTargets: declaredOuts,
    requirements: reqs,
    supersededVerifyPassHashes: [],
    visibleOutcomes: readOnly
      ? [`只读完成审计：${cleanReq}`, `被审源码 SHA-256 零变化`]
      : [`实现并验证 ${reqs.length} 项需求：${cleanReq}`],
    forbiddenActions: baseForb,
    impactedPlatforms: resolvedPlats,
    examples: {
      positive: positiveCases.length ? positiveCases : ex.positive,
      negative: negativeCases.length ? negativeCases : ex.negative,
    },
    sourceSnapshotBefore: snapBefore,
    ...(preExistingDirtyFiles.length ? { preExistingDirtyFiles: [...new Set(preExistingDirtyFiles)].sort() } : {}),
  };
  const { jsonPath, mdPath } = persistContract(auditDir, taskId, contract);
  const mutated = diffHashMaps(snapBefore, collectProjectSourceHashes(root));
  if (mutated.drifted.length) throw new Error(`INTAKE_MUTATED_SOURCE:${mutated.drifted.join(',')}`);
  return { contract, jsonPath, mdPath, auditDir, sourceUnchanged: true };
}

export function amendOnePageContract({
  projectDir,
  taskId,
  additionalRequest,
  platforms,
  positiveCases = [],
  negativeCases = [],
  forbidden = [],
  eventId = '',
  readOnly: forceReadOnly = false,
  writable = false,
}) {
  if (!projectDir || !taskId) throw new Error('AMEND_MISSING_PROJECT_OR_TASK');
  if (Boolean(forceReadOnly) && Boolean(writable))
    throw new Error('CONFLICTING_WRITE_MODE_FLAGS:--read-only,--writable');
  taskId = assertSafeTaskId(taskId);
  const addText = String(additionalRequest || '').trim();
  if (!addText) throw new Error('AMEND_MISSING_ADDITIONAL_REQUEST');
  const root = resolve(projectDir);
  const found = findExistingContract(root, taskId);
  if (!found) throw new Error(`AMEND_CONTRACT_NOT_FOUND:${taskId}`);
  const prev = found.contract;
  const cleanAdd = scrubText(addText);
  const applied = Array.isArray(prev.appliedEventIds) ? [...prev.appliedEventIds] : [];
  const history = Array.isArray(prev.requestHistory) ? prev.requestHistory : [];
  const appliedMap = isPlainObject(prev.appliedEvents) ? { ...prev.appliedEvents } : {};
  for (const h of history) {
    const hid = String(h?.eventId || '').trim();
    if (hid && !Object.prototype.hasOwnProperty.call(appliedMap, hid))
      appliedMap[hid] = {
        eventId: hid,
        revision: Number(h.revision) || 1,
        request: h.request,
        writableFlag: Boolean(h.writableUnlocked),
        readOnlyFlag: Boolean(h.readOnlyLocked),
      };
  }
  const eid = String(eventId || '').trim();
  const reqHash = sha256Text(
    JSON.stringify({ request: cleanAdd, readOnly: Boolean(forceReadOnly), writable: Boolean(writable) }),
  );
  const dedupRet = () => ({
    ok: true,
    deduplicated: true,
    contract: prev,
    jsonPath: found.jsonPath,
    mdPath: join(found.auditDir, `contract-${taskId}.md`),
    auditDir: found.auditDir,
  });
  if (eid && Object.prototype.hasOwnProperty.call(appliedMap, eid)) {
    const prevEv = appliedMap[eid];
    if (
      (prevEv?.contentHash && prevEv.contentHash !== reqHash) ||
      (prevEv?.request !== undefined && prevEv.request !== cleanAdd)
    )
      throw new Error(`EVENT_ID_CONFLICT:${eid}`);
    return dedupRet();
  }
  if (eid && applied.includes(eid)) return dedupRet();
  const addIntent = analyzeWriteIntent(addText);
  const nextRo = forceReadOnly ? true : writable ? false : Boolean(prev.readOnly || addIntent.readOnly);
  const addHasScope =
    addIntent.allowedWriteScope.length > 0 ||
    addIntent.forbiddenWriteScope.length > 0 ||
    addIntent.allowedFiles.length > 0 ||
    addIntent.forbiddenFiles.length > 0;
  const nextWriteScope = addHasScope
    ? {
        allowed: addIntent.allowedWriteScope,
        forbidden: addIntent.forbiddenWriteScope,
        ...(addIntent.allowedFiles.length ? { allowedFiles: addIntent.allowedFiles } : {}),
        ...(addIntent.forbiddenFiles.length ? { forbiddenFiles: addIntent.forbiddenFiles } : {}),
      }
    : writable
      ? undefined
      : prev.writeScope;
  const lastH = history[history.length - 1];
  if (!eid && lastH && lastH.request === cleanAdd && nextRo === Boolean(prev.readOnly)) return dedupRet();
  const unlockedRoute = selectPlaybookRoute(addText);
  const nextRoute = nextRo
    ? 'read-only-investigation'
    : prev.readOnly && writable
      ? unlockedRoute === 'read-only-investigation'
        ? 'feature-delivery'
        : unlockedRoute
      : prev.selectedPlaybook;
  const addPlats = Array.isArray(platforms) && platforms.length ? platforms : detectImpactedPlatforms(addText, root);
  const mergedPlats = [
    ...new Set(
      [...(prev.impactedPlatforms || []), ...addPlats].filter(
        (p, _, a) => p !== 'desktop-or-cli' || a.every((x) => x === 'desktop-or-cli'),
      ),
    ),
  ];
  const mergedEps = [...(prev.declaredEntrypoints || [])];
  for (const ep of extractDeclaredEntrypoints(addText, root))
    if (!mergedEps.some((x) => x.scriptRelPath === ep.scriptRelPath && x.rawSpec === ep.rawSpec))
      mergedEps.push({ ...ep, id: `ENTRY-${mergedEps.length + 1}` });
  const mergedOuts = [
    ...new Set([
      ...(prev.declaredOutputTargets || []),
      ...extractDeclaredOutputTargets(addText),
      ...mergedEps.flatMap((e) => e.inlineOutputTargets || []),
    ]),
  ];
  const prevReqs = Array.isArray(prev.requirements) ? prev.requirements.map((r) => ({ ...r })) : [];
  const nextRev = (Number(prev.revision) || 1) + 1;
  const prevEpoch = Number(prev.authorizationEpoch) || 1;
  const nextEpoch = nextRo !== Boolean(prev.readOnly) ? prevEpoch + 1 : prevEpoch;
  const freshReqs = extractVerifiableRequirements(addText, nextRoute, mergedPlats, mergedEps, mergedOuts);
  const addedReqs = [];
  const boundDir = (b) => (b?.op === 'min' || b?.op === 'gt' ? 'min' : 'max');
  const mergeBoundsReplace = (oldBounds = [], newBounds = []) => {
    const out = [...(oldBounds || [])];
    for (const nb of newBounds || []) {
      const dir = boundDir(nb);
      const idx = out.findIndex((ob) => boundDir(ob) === dir);
      if (idx >= 0) out[idx] = nb;
      else out.push(nb);
    }
    return out;
  };
  for (const r of freshReqs) {
    const existIdx = prevReqs.findIndex((er) => er.clause === r.clause);
    if (existIdx >= 0) {
      const cur = prevReqs[existIdx];
      const newBounds = r.constraints?.numericBounds || r.expectationSpec?.numericBounds || [];
      const newScopes = r.constraints?.noTouchScopes || [];
      if (newBounds.length || newScopes.length) {
        const mergedB = mergeBoundsReplace(cur.constraints?.numericBounds || [], newBounds);
        const mergedS = [...(cur.constraints?.noTouchScopes || []), ...newScopes];
        const mergedRaw = [
          ...(cur.constraints?.rawClauses || []).filter(
            (rc) => !(newBounds.length && (cur.constraints?.numericBounds || []).some((ob) => ob.raw === rc)),
          ),
          ...(r.constraints?.rawClauses || []),
        ];
        prevReqs[existIdx] = {
          ...cur,
          updatedInRevision: nextRev,
          status: 'PENDING',
          constraints: {
            ...(cur.constraints || {}),
            numericBounds: mergedB,
            noTouchScopes: mergedS,
            rawClauses: [...new Set(mergedRaw)],
          },
          expectationSpec: {
            ...(cur.expectationSpec || r.expectationSpec || {}),
            numericBounds: mergedB,
            noTouchScopes: mergedS,
          },
        };
      }
      continue;
    }
    addedReqs.push({
      ...r,
      id: `REQ-${prevReqs.length + addedReqs.length + 1}`,
      addedInRevision: nextRev,
      status: 'PENDING',
    });
  }
  const addEx = buildExamples(nextRoute, mergedPlats, addedReqs);
  const basePrevForb = !nextRo
    ? (prev.forbiddenActions || []).filter((x) => !/只读审计约束/.test(x))
    : prev.forbiddenActions || [];
  const mergedForb = buildContractForbid(
    addedReqs,
    [...(Array.isArray(forbidden) ? forbidden : []), ...basePrevForb],
    nextRo,
  );
  const nowIso = new Date().toISOString();
  const targetDir = resolveStudioAuditDir(root, nextRo);
  const superseded = supersedeVerifyPasses(
    [found.auditDir, targetDir],
    taskId,
    nextRev,
    nowIso,
    prev.supersededVerifyPassHashes || [],
  );
  if (eid) {
    appliedMap[eid] = {
      eventId: eid,
      revision: nextRev,
      at: nowIso,
      contentHash: reqHash,
      request: cleanAdd,
      readOnlyFlag: Boolean(forceReadOnly),
      writableFlag: Boolean(writable),
      resultingReadOnly: nextRo,
      authEpochAtApply: nextEpoch,
    };
    if (!applied.includes(eid)) applied.push(eid);
  }
  const updated = {
    ...prev,
    schema: 4,
    revision: nextRev,
    authorizationEpoch: nextEpoch,
    updatedAt: nowIso,
    plainRequest: `${prev.plainRequest}；【补充约束 rev${nextRev}】${cleanAdd}`,
    requestHistory: [
      ...history,
      {
        revision: nextRev,
        at: nowIso,
        request: cleanAdd,
        eventId: eid || null,
        ...(writable ? { writableUnlocked: true } : {}),
        ...(forceReadOnly ? { readOnlyLocked: true } : {}),
      },
    ],
    appliedEventIds: applied,
    appliedEvents: appliedMap,
    selectedPlaybook: nextRoute,
    readOnly: nextRo,
    writeScope: nextWriteScope,
    auditDir: targetDir,
    impactedPlatforms: mergedPlats,
    declaredEntrypoints: mergedEps,
    declaredOutputTargets: mergedOuts,
    requirements: [...prevReqs, ...addedReqs],
    forbiddenActions: mergedForb,
    examples: {
      positive: [...new Set([...(prev.examples?.positive || []), ...positiveCases, ...addEx.positive])],
      negative: [...new Set([...(prev.examples?.negative || []), ...negativeCases, ...addEx.negative])],
    },
    supersededVerifyPassHashes: superseded,
  };
  const { jsonPath, mdPath } = persistContract(targetDir, taskId, updated);
  if (resolve(found.auditDir) !== resolve(targetDir)) {
    const oldFiles = [join(found.auditDir, `contract-${taskId}.json`), join(found.auditDir, `contract-${taskId}.md`)];
    for (const oldFile of oldFiles) {
      try {
        if (existsSync(oldFile)) unlinkSync(oldFile);
      } catch {}
    }
    const oldSnapRoot = resolveSnapRootFromAuditDir(found.auditDir);
    if (oldSnapRoot)
      try {
        removeApprovedEntriesFromSnapshot(oldSnapRoot, [
          `.audit/contract-${taskId}.json`,
          `.audit/contract-${taskId}.md`,
        ]);
      } catch {}
  }
  recordTaskInteractionEvent({
    projectDir: root,
    taskId,
    auditDir: targetDir,
    kind: 'boss_amendment',
    detail: cleanAdd,
    eventId: eid,
  });
  return {
    ok: true,
    deduplicated: false,
    contract: updated,
    addedRequirements: addedReqs,
    invalidatedPreviousVerifyPass: superseded.length > (prev.supersededVerifyPassHashes || []).length,
    jsonPath,
    mdPath,
    auditDir: targetDir,
  };
}

export function deferContractRequirements({ projectDir, taskId, reqIds, reason, phase = 'phase-2' }) {
  if (!projectDir || !taskId) throw new Error('DEFER_MISSING_PROJECT_OR_TASK');
  taskId = assertSafeTaskId(taskId);
  const ids = (Array.isArray(reqIds) ? reqIds : String(reqIds || '').split(','))
    .map((s) => String(s || '').trim())
    .filter(Boolean);
  if (!ids.length) throw new Error('DEFER_MISSING_REQ_IDS');
  const cleanReason = scrubText(String(reason || '').trim());
  if (!cleanReason) throw new Error('DEFER_MISSING_REASON');
  const cleanPhase = scrubText(String(phase || 'phase-2').trim()) || 'phase-2';
  const found = findExistingContract(resolve(projectDir), taskId);
  if (!found) throw new Error(`DEFER_CONTRACT_NOT_FOUND:${taskId}`);
  const prev = found.contract;
  const reqs = Array.isArray(prev.requirements) ? prev.requirements.map((r) => ({ ...r })) : [];
  const missing = ids.filter((id) => !reqs.some((r) => r.id === id));
  if (missing.length) throw new Error(`DEFER_UNKNOWN_REQ_IDS:${missing.join(',')}`);
  const nowIso = new Date().toISOString();
  const idSet = new Set(ids);
  for (const r of reqs)
    if (idSet.has(r.id))
      Object.assign(r, {
        status: 'DEFERRED',
        deferredReason: cleanReason,
        deferredPhase: cleanPhase,
        deferredAt: nowIso,
      });
  const nextRev = (Number(prev.revision) || 1) + 1;
  const superseded = supersedeVerifyPasses(
    [found.auditDir],
    taskId,
    nextRev,
    nowIso,
    prev.supersededVerifyPassHashes || [],
  );
  const updated = {
    ...prev,
    revision: nextRev,
    updatedAt: nowIso,
    requirements: reqs,
    supersededVerifyPassHashes: superseded,
    requestHistory: [
      ...(prev.requestHistory || []),
      { revision: nextRev, at: nowIso, action: 'defer', reqIds: ids, reason: cleanReason, phase: cleanPhase },
    ],
  };
  const { jsonPath, mdPath } = persistContract(found.auditDir, taskId, updated);
  return {
    ok: true,
    taskId,
    revision: nextRev,
    deferredReqIds: ids,
    phase: cleanPhase,
    reason: cleanReason,
    contract: updated,
    jsonPath,
    mdPath,
    auditDir: found.auditDir,
    supersededVerifyPassHashes: superseded,
  };
}

export function recordTaskInteractionEvent({
  projectDir,
  taskId,
  auditDir = '',
  kind = 'tech_question',
  detail = '',
  eventId = '',
}) {
  if (!projectDir || !taskId) throw new Error('INTERACTION_EVENT_ARGS_REQUIRED');
  taskId = assertSafeTaskId(taskId);
  const root = resolve(projectDir);
  const ex = findExistingContract(root, taskId);
  const dir = auditDir || ex?.auditDir || resolveStudioAuditDir(root, Boolean(ex?.contract?.readOnly));
  mkdirSync(dir, { recursive: true });
  const ledgerPath = join(dir, `interaction-ledger-${taskId}.jsonl`);
  if (eventId && existsSync(ledgerPath))
    for (const l of readFileSync(ledgerPath, 'utf8').split(/\r?\n/).filter(Boolean)) {
      try {
        if (JSON.parse(l)?.eventId === eventId) return { ok: true, deduplicated: true, ledgerPath };
      } catch {}
    }
  const entry = {
    taskId,
    kind: String(kind || 'tech_question'),
    detail: scrubText(String(detail || '')),
    eventId: eventId || null,
    at: new Date().toISOString(),
  };
  appendFileSync(ledgerPath, `${JSON.stringify(entry)}\n`, 'utf8');
  return { ok: true, deduplicated: false, ledgerPath, entry };
}

export function readTaskInteractionMetrics(auditDir, taskId, overrides = {}) {
  const m = {
    humanRelayCount: 0,
    midTaskTechQuestions: 0,
    bossAmendmentCount: 0,
    permissionPromptCount: 0,
    totalEvents: 0,
  };
  const map = {
    human_relay: 'humanRelayCount',
    tech_question: 'midTaskTechQuestions',
    boss_amendment: 'bossAmendmentCount',
    permission_prompt: 'permissionPromptCount',
  };
  const lp = auditDir ? join(auditDir, `interaction-ledger-${taskId}.jsonl`) : '';
  if (lp && existsSync(lp))
    for (const l of readFileSync(lp, 'utf8').split(/\r?\n/).filter(Boolean)) {
      try {
        const ev = JSON.parse(l);
        m.totalEvents++;
        if (map[ev?.kind]) m[map[ev.kind]]++;
      } catch {}
    }
  if (typeof overrides.humanRelayCount === 'number' && overrides.humanRelayCount > 0)
    m.humanRelayCount = Math.max(m.humanRelayCount, Math.floor(overrides.humanRelayCount));
  if (typeof overrides.midTaskTechQuestions === 'number' && overrides.midTaskTechQuestions > 0)
    m.midTaskTechQuestions = Math.max(m.midTaskTechQuestions, Math.floor(overrides.midTaskTechQuestions));
  return { ...m, ledgerPath: lp || null };
}

function encodeResourceKey(resource) {
  const raw = String(resource || '').trim();
  if (!raw) throw new Error('INVALID_RESOURCE');
  if (/^[a-zA-Z0-9._-]{1,64}$/.test(raw) && !raw.includes('..')) return raw;
  const ascii =
    raw
      .replace(/[^a-zA-Z0-9._-]/g, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, 24) || 'res';
  return `${ascii}_${sha256Text(raw).slice(0, 16)}`;
}

function readResourceGen(coordDir, safeRes) {
  const genPath = join(resolve(coordDir), 'generations', `${safeRes}.json`);
  const shard = safeReadJson(genPath, null);
  if (isPlainObject(shard) && Number.isFinite(Number(shard.generation)))
    return { genPath, latest: Number(shard.generation) };
  const legacy = safeReadJson(join(resolve(coordDir), 'generations.json'), null);
  return { genPath, latest: Number(legacy?.[safeRes]) || 0 };
}

function readLease(coordDir, resource) {
  const rawRes = String(resource || '').trim();
  const safeRes = encodeResourceKey(rawRes);
  const locksRoot = join(resolve(coordDir), 'locks');
  const lockDir = join(locksRoot, `${safeRes}.lock`);
  const leasePath = join(lockDir, 'lease.json');
  const { genPath, latest } = readResourceGen(coordDir, safeRes);
  const cur = safeReadJson(leasePath, null);
  return { rawRes, safeRes, locksRoot, lockDir, leasePath, genPath, cur, latestGen: latest };
}

export function acquireStudioLease({ coordDir, resource, owner, ttlMs = 120_000, now = Date.now() }) {
  if (!coordDir || !resource || !owner) throw new Error('LEASE_ARGS_REQUIRED');
  if (!Number.isFinite(ttlMs) || ttlMs <= 0) throw new Error(`INVALID_LEASE_TTL:${ttlMs}`);
  if (!Number.isFinite(now)) throw new Error(`INVALID_LEASE_NOW:${now}`);
  const { safeRes, locksRoot, lockDir, leasePath, genPath } = readLease(coordDir, resource);
  mkdirSync(locksRoot, { recursive: true });
  const tryMk = () => {
    try {
      mkdirSync(lockDir);
      return true;
    } catch (e) {
      if (e?.code === 'EEXIST') return false;
      throw e;
    }
  };
  let takeoverReason = 'fresh_acquire';
  if (!tryMk()) {
    const cur = safeReadJson(leasePath, null);
    const isRel = cur?.status === 'handover_released';
    const isExp = cur && Number.isFinite(cur.expiresAt) && now > cur.expiresAt;
    let isOrphanEmptyLock = false;
    if (!cur && !existsSync(leasePath)) {
      try {
        const st = lstatSync(lockDir);
        if (st.isDirectory() && now - st.mtimeMs > 30_000) isOrphanEmptyLock = true;
      } catch {}
    }
    if (!isOrphanEmptyLock && (!cur || (!isRel && !isExp)))
      return { acquired: false, reason: 'RESOURCE_BUSY', holder: cur };
    if (isRel && cur.releasedForOwner && cur.releasedForOwner !== owner)
      return { acquired: false, reason: 'HANDOVER_TARGET_MISMATCH', holder: cur };
    takeoverReason = isOrphanEmptyLock
      ? 'crash_empty_lock_recovery'
      : isRel
        ? 'graceful_handover'
        : 'expired_crash_recovery';
    const tomb = `${lockDir}.reclaim.${process.pid}.${randomUUID()}`;
    try {
      renameSync(lockDir, tomb);
      rmSync(tomb, { recursive: true, force: true });
    } catch {
      return { acquired: false, reason: 'CONTENTION_LOST' };
    }
    if (!tryMk()) return { acquired: false, reason: 'CONTENTION_LOST' };
  }
  const generation = readResourceGen(coordDir, safeRes).latest + 1;
  mkdirSync(dirname(genPath), { recursive: true });
  atomicWriteJson(genPath, { resource: String(resource).trim(), resourceKey: safeRes, generation });
  const lease = {
    resource: String(resource).trim(),
    resourceKey: safeRes,
    owner,
    status: 'active',
    token: randomUUID(),
    generation,
    pid: process.pid,
    acquiredAt: now,
    expiresAt: now + ttlMs,
    takeoverReason,
  };
  atomicWriteJson(leasePath, lease);
  return { acquired: true, lease, takeoverReason };
}

export function releaseStudioLease({
  coordDir,
  resource,
  token,
  generation,
  reason = 'handover',
  nextOwner = null,
  now = Date.now(),
}) {
  assertStudioFencing({ coordDir, resource, token, generation, now });
  const { leasePath, cur } = readLease(coordDir, resource);
  const released = {
    ...cur,
    status: 'handover_released',
    releasedAt: now,
    releaseReason: scrubText(reason),
    releasedForOwner: nextOwner ? String(nextOwner) : null,
  };
  atomicWriteJson(leasePath, released);
  return { released: true, lease: released };
}

export function assertStudioFencing({ coordDir, resource, token, generation, now = Date.now() }) {
  if (!coordDir || !resource || !token || !Number.isInteger(generation) || generation < 1)
    throw new Error('FENCING_CREDENTIALS_REQUIRED');
  const { leasePath, cur, latestGen } = readLease(coordDir, resource);
  if (latestGen !== generation) throw new Error(`FENCING_TOKEN_SUPERSEDED: gen=${generation} != latest=${latestGen}`);
  if (!existsSync(leasePath)) throw new Error('LEASE_MISSING');
  if (!isPlainObject(cur)) throw new Error('LEASE_CORRUPT_OR_INVALID');
  if (cur.status !== 'active') throw new Error(`LEASE_RELEASED_OR_INACTIVE:${cur.status}`);
  if (cur.token !== token || now > cur.expiresAt) throw new Error('LEASE_INVALID_OR_EXPIRED');
  return true;
}

function checkSafeAccess(rawPath, root, policy, { allowAudit = false, allowExternal = false } = {}) {
  if (!rawPath || typeof rawPath !== 'string' || !rawPath.trim() || rawPath.includes('\0'))
    return { allowed: false, reason: 'INVALID_PATH' };
  const rootAbs = resolve(root);
  const abs = isAbsolute(rawPath) ? resolve(rawPath) : resolve(rootAbs, rawPath);
  const isPriv = (p) =>
    PRIVATE_ABS_RES.some((r) => r.test(p)) || p.split('/').some((s) => BUILT_IN_PRIVATE_DIR_NAMES.has(s));
  if (isPriv(normalizePathForScan(abs))) return { allowed: false, reason: 'BUILT_IN_PRIVATE_PATH' };
  const inside = resolveSafePathInsideRoot(rootAbs, rawPath);
  if (inside.ok) {
    if (!allowAudit && inside.relPath.toLowerCase().split('/')[0] === '.audit')
      return { allowed: false, reason: 'AUDIT_DIR_NOT_ALLOWED' };
    if (isSensitivePath(inside.relPath, policy.accepted))
      return { allowed: false, reason: 'TRUSTED_PROJECT_SENSITIVE_EXCLUSION' };
    const exists = existsSync(inside.absPath);
    return {
      allowed: true,
      abs: inside.absPath,
      rel: inside.relPath,
      exists,
      lst: exists ? lstatSync(inside.absPath) : null,
    };
  }
  if (!allowExternal || inside.reason !== 'OUTSIDE_PROJECT_ROOT')
    return { allowed: false, reason: inside.reason || 'PATH_BLOCKED', blockedSegment: inside.relPath || null };
  const rm = /^(?:[A-Za-z]:\\|\/)/.exec(abs);
  const parts = abs
    .slice(rm ? rm[0].length : 0)
    .split(/[\\/]+/)
    .filter(Boolean);
  let cur = rm ? rm[0] : '';
  let exists = false;
  let lst = null;
  for (let i = 0; i < parts.length; i++) {
    cur = join(cur, parts[i]);
    if (!existsSync(cur)) {
      exists = false;
      lst = null;
      break;
    }
    const st = lstatSync(cur);
    if (st.isSymbolicLink()) return { allowed: false, reason: 'SYMLINK_OR_JUNCTION_IN_PATH', blockedSegment: cur };
    if (isPriv(normalizePathForScan(realpathSafe(cur))))
      return { allowed: false, reason: 'REALPATH_TARGETS_EXCLUDED_PRIVATE_PATH' };
    if (i === parts.length - 1) {
      exists = true;
      lst = st;
    }
  }
  return { allowed: true, abs, rel: null, exists, lst };
}

function loadCheckpointFile(root, policy, resource = '') {
  const readOne = (relPath) => {
    const latestPath = join(root, ...relPath.split('/'));
    const chk = checkSafeAccess(relPath, root, policy, { allowAudit: true });
    if (!chk.allowed) return { ok: false, kind: 'blocked', latestPath, chk };
    if (!chk.exists || !chk.lst?.isFile()) return { ok: false, kind: 'missing', latestPath, chk };
    let cp;
    try {
      cp = JSON.parse(readFileSync(chk.abs, 'utf8'));
    } catch (e) {
      return {
        ok: false,
        kind: 'corrupt',
        latestPath,
        reason: `JSON_PARSE_FAILED:${e instanceof Error ? e.message : String(e)}`,
      };
    }
    if (
      !cp ||
      typeof cp !== 'object' ||
      Array.isArray(cp) ||
      typeof cp.taskId !== 'string' ||
      !cp.taskId.trim() ||
      typeof cp.phase !== 'string' ||
      !cp.phase.trim()
    )
      return { ok: false, kind: 'corrupt', latestPath, reason: 'MISSING_REQUIRED_TASK_OR_PHASE_FIELDS' };
    return { ok: true, latestPath, cp, matchedRel: relPath };
  };
  const globalRes = readOne('.audit/checkpoints/latest.json');
  if (!globalRes.ok && globalRes.kind !== 'missing') return globalRes;
  if (typeof resource === 'string' && resource.trim()) {
    const reqKey = encodeResourceKey(resource);
    const resMatch =
      globalRes.ok &&
      (globalRes.cp.resourceKey === reqKey ||
        (!globalRes.cp.resourceKey &&
          (!globalRes.cp.resource || String(globalRes.cp.resource).trim() === resource.trim())));
    if (resMatch) return globalRes;
    const perRes = readOne(`.audit/checkpoints/latest-${reqKey}.json`);
    if (perRes.ok || perRes.kind !== 'missing') return perRes;
  }
  return globalRes;
}

export function inspectStudioCheckpoint(projectDir) {
  const root = resolve(projectDir);
  const policy = loadTrustedProjectExclusions(root);
  const loaded = loadCheckpointFile(root, policy);
  if (!loaded.ok) {
    if (loaded.kind === 'blocked')
      return {
        state: 'corrupt',
        code: 'CHECKPOINT_PATH_BLOCKED',
        blockedByPathPolicy: true,
        latestPath: loaded.latestPath,
        reason: loaded.chk.reason,
        blockedSegment: loaded.chk.blockedSegment || null,
      };
    if (loaded.kind === 'corrupt')
      return { state: 'corrupt', code: 'CHECKPOINT_CORRUPT', latestPath: loaded.latestPath, reason: loaded.reason };
    const ac = checkSafeAccess('.audit', root, policy, { allowAudit: true });
    let legacyFiles = [];
    if (ac.allowed && ac.exists && ac.lst?.isDirectory()) {
      try {
        legacyFiles = readdirSync(ac.abs)
          .filter((f) => f.startsWith('checkpoint-') && f.endsWith('.json'))
          .sort();
      } catch {}
    }
    return { state: legacyFiles.length ? 'legacy_mismatch' : 'none', latestPath: loaded.latestPath, legacyFiles };
  }
  const { cp, latestPath } = loaded;
  return {
    state: isCpDone(cp) ? 'completed' : 'in_progress',
    latestPath,
    taskId: scrubText(cp.taskId),
    phase: scrubText(cp.phase),
    generation: Number.isInteger(cp.generation) ? cp.generation : null,
    unverifiedCount: Array.isArray(cp.unverified) ? cp.unverified.length : 0,
    pendingEffectsCount: (cp.pendingEffects || []).filter(
      (e) => e && (e.state === 'UNKNOWN' || e.state === 'IN_FLIGHT'),
    ).length,
    nextStep: scrubText(cp.nextStep || ''),
    inheritedPermissions: { ...BASE_PERMS },
  };
}

const canonCpRel = (rawPath, root) => {
  const s = String(rawPath || '').trim();
  if (!s) return '';
  const abs = isAbsolute(s) ? resolve(s) : resolve(root, s.replace(/\\/g, '/'));
  return px(relative(resolve(root), abs)).replace(/^\.\//, '');
};

const cpPathKey = (rel) => {
  const n = normRelPosix(rel);
  return process.platform === 'win32' ? n.toLowerCase() : n;
};

export function saveStudioCheckpoint({
  projectDir,
  coordDir,
  resource,
  lease,
  taskId,
  phase,
  verified = [],
  unverified = [],
  pendingEffects = [],
  nextStep,
  now = Date.now(),
}) {
  if (!lease || typeof lease !== 'object') throw new Error('CHECKPOINT_LEASE_REQUIRED');
  assertStudioFencing({ coordDir, resource, token: lease.token, generation: lease.generation, now });
  const root = resolve(projectDir);
  const policy = loadTrustedProjectExclusions(root);
  const lc = checkSafeAccess('.audit/checkpoints/latest.json', root, policy, { allowAudit: true });
  const hc = checkSafeAccess('.audit/checkpoints/history.jsonl', root, policy, { allowAudit: true });
  const resKey = encodeResourceKey(resource);
  const rc = checkSafeAccess(`.audit/checkpoints/latest-${resKey}.json`, root, policy, { allowAudit: true });
  if (!lc.allowed || !hc.allowed || !rc.allowed)
    throw new Error(`CHECKPOINT_PATH_BLOCKED:${(!lc.allowed ? lc : !hc.allowed ? hc : rc).reason}`);
  mkdirSync(join(root, '.audit', 'checkpoints'), { recursive: true });
  const cleanEff = (Array.isArray(pendingEffects) ? pendingEffects : []).map((eff) =>
    !eff || typeof eff !== 'object' || Array.isArray(eff)
      ? sanitizeForExternalReport(eff)
      : Object.fromEntries(
          Object.entries(eff).map(([k, v]) => [
            k,
            /^(?:token|leaseToken|secret|apiKey|passphrase|password|privateKey)$/i.test(k)
              ? v
                ? '***REDACTED***'
                : v
              : (k === 'targetPath' || k === 'receiptPath') && typeof v === 'string'
                ? v
                : sanitizeForExternalReport(v),
          ]),
        ),
  );
  const record = {
    schema: 3,
    taskId: scrubText(taskId),
    resource: String(resource).trim(),
    resourceKey: resKey,
    phase: scrubText(phase),
    generation: lease.generation,
    owner: scrubText(lease.owner),
    timestamp: new Date(now).toISOString(),
    fileHashes: collectProjectSourceHashes(root),
    verified: verified.map((v) => scrubText(typeof v === 'string' ? v : v.id)),
    verifiedMeta: verified.map((v) =>
      typeof v === 'string'
        ? { id: scrubText(v), files: [], immutable: false }
        : {
            id: scrubText(v.id),
            files: (v.files || []).map((f) => canonCpRel(f, root)).filter(Boolean),
            immutable: Boolean(v.immutable),
          },
    ),
    unverified: unverified.map(scrubText),
    pendingEffects: cleanEff,
    nextStep: scrubText(nextStep ?? ''),
    inheritedPermissions: { ...BASE_PERMS },
  };
  atomicWriteJson(rc.abs, record);
  atomicWriteJson(lc.abs, record);
  appendFileSync(hc.abs, `${JSON.stringify(record)}\n`, 'utf8');
  try {
    patchTrustedProtectedSnapshot(root, [rc.abs, lc.abs, hc.abs]);
  } catch {}
  return { latestPath: lc.abs, resourceCheckpointPath: rc.abs, record };
}

export function resumeStudioCheckpoint({
  projectDir,
  coordDir,
  resource,
  newOwner,
  capabilities = { canWrite: false, canExec: false },
  additionalRequest = '',
  eventId = '',
  now = Date.now(),
}) {
  if (!projectDir || !coordDir || !resource || !newOwner) throw new Error('RESUME_ARGS_REQUIRED');
  const root = resolve(projectDir);
  const policy = loadTrustedProjectExclusions(root);
  const reqResKey = encodeResourceKey(resource);
  const loaded = loadCheckpointFile(root, policy, resource);
  if (!loaded.ok)
    throw new Error(
      loaded.kind === 'blocked'
        ? `CHECKPOINT_PATH_BLOCKED:${loaded.chk.reason}`
        : loaded.kind === 'missing'
          ? 'CHECKPOINT_MISSING'
          : `CHECKPOINT_CORRUPT:${loaded.reason}`,
    );
  const { cp } = loaded;
  if (
    (cp.resourceKey && cp.resourceKey !== reqResKey) ||
    (!cp.resourceKey && cp.resource && String(cp.resource).trim() !== String(resource).trim())
  )
    return {
      ok: false,
      mode: 'checkpoint_resource_mismatch',
      code: 'CHECKPOINT_RESOURCE_MISMATCH',
      requestedResource: String(resource).trim(),
      checkpointResource: cp.resource || cp.resourceKey,
      taskId: scrubText(cp.taskId),
      inheritedPermissions: { ...BASE_PERMS },
    };
  const curHashes = collectProjectSourceHashes(root);
  const diff = diffHashMaps(cp.fileHashes, curHashes);
  const beforeKeySet = new Set(Object.keys(cp.fileHashes || {}).map(cpPathKey));
  const curKeySet = new Set(Object.keys(curHashes || {}).map(cpPathKey));
  const driftedKeySet = new Set(diff.drifted.map(cpPathKey));
  const metas = cp.verifiedMeta?.length
    ? cp.verifiedMeta
    : (cp.verified || []).map((id) => ({ id, files: [], immutable: false }));
  const skipVerified = [];
  const mustReverify = [];
  for (const e of metas) {
    const id = String(e.id || '');
    const ef = (e.files || []).map((f) => canonCpRel(f, root)).filter(Boolean);
    const efBad = ef.some(
      (f) =>
        f.startsWith('..') ||
        !beforeKeySet.has(cpPathKey(f)) ||
        !curKeySet.has(cpPathKey(f)) ||
        driftedKeySet.has(cpPathKey(f)),
    );
    const canSkip = ef.length
      ? !efBad
      : !diff.drifted.length || (e.immutable === true && !driftedKeySet.has(cpPathKey(canonCpRel(id, root))));
    (canSkip ? skipVerified : mustReverify).push(id);
  }
  const reconciledEffects = [];
  const unknownEffects = [];
  const pushRec = (eff, basis, sha) =>
    reconciledEffects.push({
      ...eff,
      reconciledState: 'ALREADY_COMPLETED_DO_NOT_REPEAT',
      verificationBasis: basis,
      observedSha256: sha,
    });
  const pushBlk = (eff, reason) =>
    unknownEffects.push({
      ...eff,
      observedOnDisk: false,
      blockedByPathPolicy: true,
      doNotRepeat: true,
      reconcileReason: reason,
    });
  const pushObs = (eff, sha, reason) =>
    unknownEffects.push({ ...eff, observedOnDisk: true, observedSha256: sha, reconcileReason: reason });
  const effList = Array.isArray(cp.pendingEffects) ? cp.pendingEffects : [];
  const effAbsKey = (raw) => normalizePathKey(realpathSafe(isAbsolute(raw) ? resolve(raw) : resolve(root, raw)));
  const receiptUsage = new Map();
  for (const eff of effList) {
    if (!eff || (eff.state !== 'UNKNOWN' && eff.state !== 'IN_FLIGHT')) continue;
    if (
      typeof eff.receiptPath === 'string' &&
      eff.receiptPath.trim() &&
      typeof eff.targetPath === 'string' &&
      eff.targetPath.trim()
    ) {
      const rk = effAbsKey(eff.receiptPath.trim());
      const tk = effAbsKey(eff.targetPath.trim());
      if (!receiptUsage.has(rk)) receiptUsage.set(rk, new Set());
      receiptUsage.get(rk).add(tk);
    }
  }
  for (const eff of effList) {
    if (!eff || (eff.state !== 'UNKNOWN' && eff.state !== 'IN_FLIGHT')) continue;
    if (!eff.targetPath || typeof eff.targetPath !== 'string' || !eff.targetPath.trim()) {
      unknownEffects.push(eff);
      continue;
    }
    const tc = checkSafeAccess(eff.targetPath, root, policy, { allowAudit: false, allowExternal: true });
    if (!tc.allowed) {
      pushBlk(eff, `EFFECT_TARGET_PATH_BLOCKED:${tc.reason}`);
      continue;
    }
    const hasRecDecl = typeof eff.receiptPath === 'string' && Boolean(eff.receiptPath.trim());
    const rc = hasRecDecl
      ? checkSafeAccess(eff.receiptPath, root, policy, { allowAudit: true, allowExternal: true })
      : null;
    if (tc.exists && tc.lst?.isFile()) {
      const sha = sha256File(tc.abs);
      const effTargetKey = normalizePathKey(realpathSafe(tc.abs));
      const effTargetRelKey = cpPathKey(canonCpRel(eff.targetPath, root));
      const proofs = [];
      let failReason = '';
      let blockedReason = '';
      const hasExpShaDecl =
        eff.expectedSha256 !== undefined && eff.expectedSha256 !== null && String(eff.expectedSha256).trim() !== '';
      if (hasExpShaDecl) {
        const expSha = String(eff.expectedSha256).trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(expSha)) failReason ||= 'INVALID_EXPECTED_SHA256_FORMAT';
        else if (expSha !== sha) failReason ||= 'EXPECTED_SHA256_MISMATCH';
        else proofs.push('expected_sha256_matched');
      }
      if (rc) {
        if (!rc.allowed) blockedReason = `EFFECT_RECEIPT_PATH_BLOCKED:${rc.reason}`;
        else if (!rc.exists || !rc.lst?.isFile()) failReason ||= 'REQUIRED_RECEIPT_MISSING';
        else {
          const rec = safeReadJson(rc.abs, null);
          const recSha =
            rec?.targetSha256 !== undefined && rec?.targetSha256 !== null ? String(rec.targetSha256).trim() : '';
          const recTgt = typeof rec?.targetPath === 'string' ? rec.targetPath.trim() : '';
          const tgtMatch =
            !recTgt || effAbsKey(recTgt) === effTargetKey || cpPathKey(canonCpRel(recTgt, root)) === effTargetRelKey;
          const sharedReceipt = (receiptUsage.get(normalizePathKey(realpathSafe(rc.abs)))?.size || 0) > 1;
          if (!isPlainObject(rec)) failReason ||= 'RECEIPT_INVALID_JSON';
          else if (rec.ok !== true) failReason ||= 'RECEIPT_NOT_OK';
          else if (!cp.taskId || rec.taskId !== cp.taskId) failReason ||= 'RECEIPT_TASK_ID_MISMATCH';
          else if (recSha && (!/^[0-9a-f]{64}$/i.test(recSha) || recSha.toLowerCase() !== sha))
            failReason ||= 'RECEIPT_TARGET_SHA256_MISMATCH';
          else if (!tgtMatch) failReason ||= 'RECEIPT_TARGET_PATH_MISMATCH';
          else if (sharedReceipt && (!recTgt || !recSha || recSha.toLowerCase() !== sha))
            failReason ||= 'RECEIPT_REUSED_ACROSS_MULTIPLE_TARGETS';
          else proofs.push('task_bound_receipt_matched');
        }
      }
      const hasContentDecl =
        (typeof eff.expectedContent === 'string' && Boolean(eff.expectedContent)) ||
        eff.expectedTaskMarker !== undefined;
      if (!blockedReason && hasContentDecl) {
        let txt = null;
        try {
          txt = readFileSync(tc.abs, 'utf8');
        } catch {}
        if (txt === null) failReason ||= 'EXPECTED_CONTENT_UNREADABLE';
        else if (typeof eff.expectedContent === 'string' && eff.expectedContent && !txt.includes(eff.expectedContent))
          failReason ||= 'EXPECTED_CONTENT_MISMATCH';
        else if (
          eff.expectedTaskMarker !== undefined &&
          (!cp.taskId || eff.expectedTaskMarker !== cp.taskId || !txt.includes(cp.taskId))
        )
          failReason ||= 'EXPECTED_TASK_MARKER_MISMATCH';
        else if (
          typeof eff.expectedContent === 'string' &&
          eff.expectedContent &&
          cp.taskId &&
          eff.expectedTaskMarker === cp.taskId
        )
          proofs.push('task_bound_content_matched');
      }
      if (blockedReason) pushBlk(eff, blockedReason);
      else if (failReason) pushObs(eff, sha, failReason);
      else if (proofs.length) pushRec(eff, proofs.join('+'), sha);
      else pushObs(eff, sha, 'UNVERIFIED_EXISTING_FILE_REQUIRES_TASK_CONTENT_OR_RECEIPT_CHECK');
      continue;
    }
    if (rc && !rc.allowed) {
      pushBlk(eff, `EFFECT_RECEIPT_PATH_BLOCKED:${rc.reason}`);
      continue;
    }
    unknownEffects.push(eff);
  }
  const strippedAdd = String(additionalRequest || '')
    .replace(/^(?:继续上次任务|继续上个任务|接着上次继续|接着做|继续执行)[，,。；;！!\s]*/i, '')
    .trim();
  const base = {
    taskId: scrubText(cp.taskId),
    phase: scrubText(cp.phase),
    driftedFiles: diff.drifted,
    skipVerified,
    reconciledEffects,
    inheritedPermissions: { ...BASE_PERMS },
  };
  if (isCpDone(cp) && !strippedAdd && !mustReverify.length && !unknownEffects.length)
    return {
      ok: true,
      mode: 'already_completed',
      alreadyCompleted: true,
      ...base,
      generation: cp.generation,
      mustReverify: [],
      unknownEffects: [],
      requiresEffectReconciliation: false,
      nextStep: null,
    };
  if (!capabilities.canWrite || !capabilities.canExec)
    return {
      ok: true,
      mode: 'advisory_only',
      verificationStatus: 'UNEXECUTED',
      canClaimPass: false,
      ...base,
      mustReverify,
      unknownEffects,
      requiresEffectReconciliation: unknownEffects.length > 0,
      nextStep: unknownEffects.length ? 'RECONCILE_UNKNOWN_EFFECTS_FIRST' : scrubText(cp.nextStep || ''),
    };
  const claimed = acquireStudioLease({ coordDir, resource, owner: newOwner, now });
  if (!claimed.acquired)
    return {
      ok: false,
      mode: 'takeover_rejected',
      code: claimed.reason === 'RESOURCE_BUSY' ? 'LIVE_LEASE_PROTECTED' : claimed.reason,
      holder: claimed.holder ? sanitizeForExternalReport(claimed.holder) : null,
      driftedFiles: diff.drifted,
      inheritedPermissions: { ...BASE_PERMS },
    };
  const amendment =
    strippedAdd && cp.taskId
      ? amendOnePageContract({ projectDir: root, taskId: cp.taskId, additionalRequest: strippedAdd, eventId })
      : null;
  return {
    ok: true,
    mode: 'active_takeover',
    takeoverReason: claimed.takeoverReason,
    newLease: claimed.lease,
    supersededGeneration: cp.generation,
    ...base,
    mustReverify,
    addedFiles: diff.added,
    removedFiles: diff.removed,
    modifiedFiles: diff.modified,
    unknownEffects,
    requiresEffectReconciliation: unknownEffects.length > 0,
    contractAmendment: amendment
      ? {
          revision: amendment.contract.revision,
          deduplicated: amendment.deduplicated,
          addedRequirements: amendment.addedRequirements || [],
        }
      : null,
    nextStep: unknownEffects.length
      ? 'RECONCILE_UNKNOWN_EFFECTS_FIRST'
      : amendment && !amendment.deduplicated
        ? `VERIFY_AMENDED_REQUIREMENTS_REV_${amendment.contract.revision}`
        : mustReverify.length
          ? `REVERIFY_DRIFTED:${mustReverify.join(',')}`
          : scrubText(cp.nextStep || ''),
  };
}

export const normList = (a) => (Array.isArray(a) ? a : []).map((x) => normRelPosix(x)).filter(Boolean);

export const trimList = (a) => (Array.isArray(a) ? a : []).map((x) => String(x || '').trim()).filter(Boolean);

export { findExistingContract } from './test-runners.mjs';
