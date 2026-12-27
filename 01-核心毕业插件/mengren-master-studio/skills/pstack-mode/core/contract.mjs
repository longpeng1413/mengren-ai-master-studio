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
} from 'node:fs';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import {
  atomicWriteJson,
  BUILT_IN_PRIVATE_DIR_NAMES,
  isSensitivePath,
  loadTrustedProjectExclusions,
  normalizePathForScan,
  realpathSafe,
  resolveSafePathInsideRoot,
  safeIsFile,
  sanitizeForExternalReport,
  scrubText,
  sha256File,
} from './fs-safety.mjs';
import { patchTrustedProtectedSnapshot, writeProtectedAuditFile } from './audit-snapshot.mjs';
import { writeSignedVerifyPassFile } from './receipt.mjs';
import { detectPlatformsFromPath, detectProjectRealPlatforms } from './surface.mjs';
import {
  collectProjectSourceHashes,
  diffHashMaps,
  findExistingContract,
  resolveStudioAuditDir,
  SOURCE_CODE_EXT_RE,
  TEST_FILE_RE,
} from './test-runners.mjs';

const BLANK_CLAUSE_RE = /(?:空白|空标题|空标签|空项|空行|空串|空名称|空姓名|空记录|空值|过滤空)/;
const DEFERRED_PHASE_RE =
  /(?:等之后|之后再|后续再|下一阶段再|第二阶段再|二期再|暂缓|后续版本再|先不做|留到下一阶段|放到下一阶段)/;
const CP_DONE_RE = /^(?:completed|done|delivered|closed|finished)$/i;
const CP_EMPTY_NEXT_RE = /^(?:none|null|n\/a|无|已完成|无需续跑|done|completed)$/i;
const DATA_EXT_RE = /\.(?:json|jsonl|txt|csv|tsv|md|xml|yaml|yml|html|out|log)$/i;
const SCRIPT_EXT_RE = /\.(?:mjs|cjs|js|ts|py)$/i;
const PRIVATE_ABS_RES = [/(?:^|\/)private-signing(?:\/|$)/i, /(?:^|\/)(?:\.ssh|\.gnupg)(?:\/|$)/i];
const ENTRY_STOP = new Set([
  'and',
  'or',
  'to',
  'from',
  'in',
  'of',
  'the',
  'a',
  'an',
  'with',
  'for',
  'on',
  'by',
  'at',
  'as',
  'into',
  'via',
  'is',
  'are',
  'was',
  'were',
  'be',
  'not',
  'no',
  'if',
  'then',
  'else',
  'but',
  'so',
  'that',
  'which',
  'where',
  'when',
  'while',
  'without',
  'must',
  'should',
  'can',
  'will',
  'does',
  'do',
  'did',
  'has',
  'have',
  'had',
]);
const PROSE_VERBS = new Set([
  'removes',
  'remove',
  'filters',
  'filter',
  'exports',
  'cleans',
  'deduplicates',
  'deduplicate',
  'fixes',
  'writes',
  'outputs',
  'returns',
  'handles',
  'preserves',
  'preserve',
  'keeps',
  'keep',
  'properly',
  'correctly',
  'safely',
  'converts',
  'transforms',
  'sorts',
  'formats',
  'ignores',
  'skips',
  'drops',
  'strips',
  'trims',
  'validates',
]);
const BASE_PERMS = Object.freeze({ liveFunds: false, productionRelease: false });
const normRel = (r) =>
  String(r || '')
    .trim()
    .replace(/^['"`《「]+|['"`》」]+$/g, '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '');
const isPlaceholder = (t) =>
  /^(?:<[^<>\r\n]+>|\[[^\[\]\r\n]+\]|\{[^{}\r\n]+\}|\$[A-Z_][A-Z0-9_]*|INPUT_FILE|OUTPUT_FILE|IN_FILE|OUT_FILE|DATA_JSON|PAYLOAD)$/i.test(
    String(t || '').trim(),
  );

const HARD_READONLY_DIRECTIVE_RE =
  /(?:先别动手|先不要动手|先别改|暂不修改|暂时不改|暂时不要写|先不写代码|不写代码|不要写代码|别写代码|不碰代码(?!风格|格式|排版|样式|注释|命名)|不动代码(?!风格|格式|排版|样式|注释|命名)|(?:禁止|不得|不要|别|勿)\s*(?:修改|改动|改|动|写)\s*(?:任何)?(?:代码(?!风格|格式|排版|样式|注释|命名)|文件|源码)|任何文件都不要动|不要动任何文件|别动任何文件|\baudit\s+only\b|\binvestigate\s+only\b|\bdo\s+not\s+(?:edit|modify|change|touch|write)\s+(?:any\s+)?(?:code|files?|source)\b)/i;
const READONLY_DOMAIN_NOUN_RE =
  /(?:只读(?:模式|状态|属性|字段|权限|视图|接口|副本|缓存|挂载|连接|查询|账号|角色|配置|文件|表|库|流|设计官|审计官|检查|命令)|无副作用|零副作用|纯函数|\bside-effect-free\b)/gi;
const SCOPED_NO_TOUCH_RE =
  /(?:别动|不要动|不得改动|不要改动|不改动|禁止修改|不得修改|不要改|别改|不修改|不要修改|勿改|勿动)\s*(?:原笔记|原件|原文件|原数据|原来的数据|原有数据|用户数据|原文档|源文件|原配置|既有接口|原有接口|旧接口|其他平台|其它平台|历史数据|已有数据|生产数据|其他模块|其它模块|其他文件|其它文件|外部仓库|线上数据|代码风格|代码格式|原有风格|原有格式|格式|排版|样式|命名|注释|其余部分)/gi;
const WRITE_ACTION_VERB_RE =
  /(?:修复|修一下|修好|改好|改一下|改掉|修改|根治|解决|改造|重构|实现|新增|添加|补充|补齐|开发|编写|重写|升级|优化|调整|拆分|合并|迁移|接入|固化|落地|删除|移除|清理|\b(?:fix|implement|refactor|add|create|update|upgrade|rewrite|migrate|remove|build)\b)/i;
const NEGATED_WRITE_CLAUSE_RE =
  /(?:不要|别|禁止|不得|不能|先不|暂不|勿|不)\s*(?:改|修改|改动|写|动|删|修复|重构|升级|变更)/g;
const LEADING_PURE_AUDIT_RE = /^(?:请|帮我|麻烦)?(?:先)?(?:只读|只|仅)(?:审核|审查|查|排查|定位|看|分析|诊断|评估)/i;
const SOFT_READONLY_RE =
  /(?:只审核|只审查|仅审核|仅审查|只审|只查|只排查|仅排查|只定位|仅定位|只看|只找原因|只分析|只诊断|只评估|只读|\bread-?only\b|别改|不要改|别动|不要动|勿改|勿动|不修改|不要修改|禁止修改|不得修改|不改动|不要改动|\bdo\s+not\s+(?:edit|modify|change|touch)\b)/i;
const CHITCHAT_CLAUSE_RE =
  /^(?:慢慢来|别着急|不着急|不用急|别急|辛苦了|辛苦|谢谢你?|感谢|多谢|麻烦了|麻烦你了?|拜托了?|加油|太棒了|好的|好吧|行吧|可以的|没问题|有劳了?|请耐心|注意休息|先这样|就这样吧?|不急|thanks?|thank\s+you|no\s+rush|take\s+your\s+time|please)$/i;
const NON_REQ_BOUNDARY_CLAUSE_RE =
  /^(?:(?:最大|最小|最多|最少|不超过|不少于|上限|下限|限制(?:在|为)?)\s*\d+(?:\.\d+)?\s*(?:[KMGT]?i?B|ms|s|秒|分钟|小时|个|条|次|行|px|%)?|(?:不要动|别动|不要改|别改|不动|不改|不得改动|不要改动|不影响)\s*(?:其他|其它)?(?:模块|代码风格|风格|格式|排版|注释|其余部分|别处))$/i;
const CASUAL_SLOW_PHRASE_RE = /(?:慢慢来|慢慢看|慢慢做|慢慢聊|慢慢查|慢慢排查|慢慢弄)/g;

export function detectReadOnlyConstraint(plainRequest) {
  const t = String(plainRequest || '').trim();
  if (!t) return false;
  if (HARD_READONLY_DIRECTIVE_RE.test(t)) return true;
  const s = t.replace(READONLY_DOMAIN_NOUN_RE, '').replace(SCOPED_NO_TOUCH_RE, '');
  const sForWrite = s.replace(NEGATED_WRITE_CLAUSE_RE, '');
  const subClauses = splitClausesRespectingBrackets(s)
    .flatMap((c) => c.split(/(?:然后|接着|随后|之后|再去|再把|再帮我)/))
    .map((c) => c.trim())
    .filter(Boolean);
  if (subClauses.length > 1) {
    const hasFollowUpWrite = subClauses.some((clause, idx) => {
      if (idx === 0 && LEADING_PURE_AUDIT_RE.test(clause)) return false;
      if (/^(?:为什么|为何|是不是|是否)/.test(clause)) return false;
      const cleanClause = clause.replace(NEGATED_WRITE_CLAUSE_RE, '');
      return WRITE_ACTION_VERB_RE.test(cleanClause);
    });
    if (hasFollowUpWrite) return false;
  }
  if (WRITE_ACTION_VERB_RE.test(sForWrite) && !LEADING_PURE_AUDIT_RE.test(t)) return false;
  return SOFT_READONLY_RE.test(s);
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
    let hasCli = existsSync(join(root, 'bin'));
    if (!hasCli && safeIsFile(join(root, 'package.json'))) {
      try {
        hasCli = Boolean(JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))?.bin);
      } catch {}
    }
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
  for (const m of text.matchAll(
    /(?:^|[\s\u3400-\u9fff，,。；;：:（(\[【`"'「《、及与和])(node(?:\.exe)?|tsx|python3?|py)(?=[ \t])/gi,
  )) {
    const lc = m[0].length > m[1].length ? m[0][0] : '';
    const sq = lc === '`' || lc === '"' || lc === "'" ? lc : lc === '「' ? '」' : lc === '《' ? '》' : '';
    const p = parseRunnerAt(text, m[1], m.index + m[0].length, sq, root);
    if (!p) continue;
    if (p.unparseable)
      add({
        rawSpec: p.rawSpec,
        kind: 'unresolved_command',
        runtime: 'unknown',
        scriptRelPath: null,
        fixedArgs: [],
        existsInProject: false,
        pathOutOfBounds: false,
        unparseableReason: p.unparseableReason || 'UNCLOSED_QUOTE_IN_ENTRYPOINT',
      });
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
    if (root && safeIsFile(join(root, 'package.json')))
      try {
        const cmdStr = String(
          JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))?.scripts?.[name] || '',
        ).trim();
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
        else if (cmdStr) res.existsInProject = true;
      } catch {}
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
    if (raw && !/^[\u3400-\u9fff]+$/.test(raw))
      add({
        rawSpec: raw,
        kind: 'unresolved_command',
        runtime: 'unknown',
        scriptRelPath: null,
        fixedArgs: [],
        existsInProject: false,
        pathOutOfBounds: false,
        unparseableReason: 'UNRESOLVED_DECLARED_COMMAND',
      });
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
  const filtered = splitClausesRespectingBrackets(clean).filter(
    (seg) =>
      !/^(?:只排查原因|暂时不要写代码|先看看问题出在哪|先别动手|只找原因|任何文件都不要动|禁止修改代码|先不要改代码|继续上次任务)$/i.test(
        seg,
      ) &&
      !CHITCHAT_CLAUSE_RE.test(seg.trim()) &&
      !NON_REQ_BOUNDARY_CLAUSE_RE.test(seg.trim()),
  );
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
        /(?:修复|修改|改进|优化|调整|开发|实现|新增|创建|补齐|处理|只审核|审核|检查|现有|当前|本地|命令行版|命令行|入口|脚本|运行|执行|写入到|写入|输出到|导出到|导出|保存到|生成文件|生成|文件|功能|逻辑|模块|问题|流程|数据|笔记|记录|清单|标题|标签|条目|内容|结果|数组|文本|文档|工具库|清理|安卓|网页版|网页端|网页|电脑端|桌面版|桌面端|服务端|后端|三端|全端|的|和|与|及|并|\bnode(?:\.exe)?\b|\bcli\b|\bexport\b|\boutput\b|\bfix\b)/gi,
        '',
      )
      .replace(/[\s，,。；;：:（）()\[\]【】`"'《》「」<>、._\-/\\]+/g, '').length;
  };
  const clauses = filtered.length >= 2 && isHeader(filtered[0]) ? filtered.slice(1) : filtered;
  if (!clauses.length && route === 'read-only-investigation')
    return [
      {
        id: 'REQ-1',
        clause: clean,
        kind: 'read_only_investigation',
        satisfactionCriteria: '只读隔离定位并输出证据，源码零变化',
        forbiddenBehavior: '严禁修改原项目文件',
        verificationMethod: 'source_hash_zero_diff',
        impactedPlatforms: [...platforms],
        status: 'PENDING',
      },
    ];
  const reqs = [];
  for (const seg of clauses) {
    const cl = scrubText(seg).trim();
    if (
      /^(?:只审核|只审查|只查|只排查|只看|只找原因|先看看问题出在哪|先别动手|暂时不要写代码|不要写代码|禁止修改代码|任何文件都不要动)$/i.test(
        cl,
      )
    )
      continue;
    const segRaw = detectImpactedPlatforms(cl, '').filter((p) => p !== 'desktop-or-cli');
    const inC = segRaw.filter((p) => Array.isArray(platforms) && platforms.includes(p));
    const isImmut =
      /(?:原笔记|原件|原文件|原数据|原来的数据|原有数据|源文件|原输入|原数组|原列表|原始[^\n，,；;]{0,12}(?:数组|数据|文件|输入|列表)).*(?:不动|别动|不要动|不得改|不能改|不改|不得修改|不能修改|不改变|不能改变|保留|不变)|(?:别动|不要动|不得改动|不要改动|不能改动|不改动|不得修改|不能修改|不改变|不能改变|保留|保护).*(?:原笔记|原件|原文件|原数据|原来的数据|原有数据|源文件|原输入|原数组|原列表|原始[^\n，,；;]{0,12}(?:数组|数据|文件|输入|列表))/i.test(
        cl,
      );
    const isDup = !isImmut && /(?:重复|两份|多份|多次生成|重复导出|重复提交)/i.test(cl);
    const isFilt =
      !isImmut && !isDup && /(?:过滤|空标题|空白|拒绝|拦截|不能|禁止|不得|别|不要|排除|校验|防止)/i.test(cl);
    const isDef = DEFERRED_PHASE_RE.test(cl);
    reqs.push({
      id: `REQ-${reqs.length + 1}`,
      clause: cl,
      kind: isImmut
        ? 'immutability_preserve_data'
        : isDup
          ? 'idempotency_no_duplicate'
          : isFilt
            ? 'filter_or_constraint'
            : 'functional_goal',
      impactedPlatforms: inC.length ? inC : segRaw.length ? segRaw : [...platforms],
      status: isDef ? 'DEFERRED' : 'PENDING',
      satisfactionCriteria: isImmut
        ? `执行前后原数据哈希一致，满足「${cl}」`
        : isDup
          ? `重复触发不产生重复产物，满足「${cl}」`
          : isFilt
            ? `合法输入通过，违规或空白输入被拦截（「${cl}」）`
            : `在目标运行入口真实执行并读回结果，达成「${cl}」`,
      forbiddenBehavior:
        isImmut || isDup || (isFilt && /(?:不能|禁止|不得|别|不要)/.test(cl)) ? `严禁违反「${cl}」` : null,
      verificationMethod: isImmut
        ? 'before_after_content_hash_comparison'
        : isDup
          ? 'artifact_count_and_repeat_trigger_check'
          : isFilt
            ? 'positive_and_negative_io_assertion'
            : 'real_entry_readback_assertion',
      ...(isDef ? { deferredReason: '需求明确声明分期延后处理', deferredPhase: 'phase-2' } : {}),
    });
  }
  if (!reqs.length) {
    const isDef = DEFERRED_PHASE_RE.test(clean);
    reqs.push({
      id: 'REQ-1',
      clause: clean,
      kind: 'functional_goal',
      satisfactionCriteria: `达成「${clean}」`,
      forbiddenBehavior: null,
      verificationMethod: 'real_entry_readback_assertion',
      impactedPlatforms: [...platforms],
      status: isDef ? 'DEFERRED' : 'PENDING',
      ...(isDef ? { deferredReason: '需求明确声明分期延后处理', deferredPhase: 'phase-2' } : {}),
    });
  }
  return reqs;
}

export function analyzeRequirementClauseSemantics(req) {
  const clause = String(req?.clause || '').trim();
  const isImmut =
    req?.kind === 'immutability_preserve_data' ||
    (/(?:不改动|不能改动|不得改动|不能修改|不得修改|不改变|不能改变).*(?:原|输入)/.test(clause) &&
      !/(?:输出|返回).*0\s*冲突/.test(clause));
  const isBlank = req?.kind === 'filter_or_constraint' && BLANK_CLAUSE_RE.test(clause);
  const isDedup = req?.kind === 'idempotency_no_duplicate';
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
  const add = !pct && /(?:遗漏|漏加|加上|加收|增加)[^\d]{0,8}(\d+(?:\.\d+)?)/.exec(clause);
  const expectedOutcome =
    pct && Number(pct[1]) > 0 && Number(pct[1]) < 100
      ? { kind: 'multiply_ratio', ratio: 1 - Number(pct[1]) / 100 }
      : add
        ? { kind: 'add_fixed', delta: Number(add[1]) }
        : null;
  return {
    isCleaningOrthogonal: isImmut || isBlank || isDedup || isOrder,
    isImmut,
    isBlank,
    isDedup,
    isOrder,
    numericAnchors,
    ruleDimensions: /(?:<=?\s*0|为\s*0|负数|非正|零或负)/.test(clause) ? [{ type: 'zero_or_negative_guard' }] : [],
    structuredRule: { expectedOutcome },
  };
}

function buildExamples(route, platforms, reqs) {
  const isRo = route === 'read-only-investigation';
  const pos = [
    isRo ? `只读分析(${platforms.join('/')})且源码零改动` : `在(${platforms.join('/')})验证合法输入产出预期`,
  ];
  const neg = [isRo ? '禁止修改原项目任何文件' : '非法或空值输入被安全拦截且原数据零损坏'];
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
    `- **原始需求**：${contract.plainRequest}`,
    `- **剧本**：\`${contract.selectedPlaybook}\`（只读：${contract.readOnly ? '是' : '否'}）`,
    `- **影响平台**：${contract.impactedPlatforms.join(', ')}`,
    '## 逐条可验证需求',
    ...(contract.requirements || []).map(
      (r) =>
        `- **${r.id}** [${r.kind}${r.status === 'DEFERRED' ? ` · DEFERRED/${r.deferredPhase || 'phase-2'}` : ''}]：${r.clause}`,
    ),
    '## 禁止行为',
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
  eventId = '',
}) {
  if (!projectDir || !String(projectDir).trim()) throw new Error('INTAKE_MISSING_PROJECT_DIR');
  taskId = assertSafeTaskId(taskId);
  const reqText = String(plainRequest || '').trim();
  if (!reqText) throw new Error('INTAKE_MISSING_PLAIN_REQUEST');
  const root = resolve(projectDir);
  if (amend && findExistingContract(root, taskId))
    return amendOnePageContract({
      projectDir: root,
      taskId,
      additionalRequest: reqText,
      platforms,
      positiveCases,
      negativeCases,
      forbidden,
      eventId,
    });
  const route = selectPlaybookRoute(reqText);
  const readOnly = detectReadOnlyConstraint(reqText) || route === 'read-only-investigation';
  const resolvedPlats =
    Array.isArray(platforms) && platforms.length ? [...new Set(platforms)] : detectImpactedPlatforms(reqText, root);
  const declaredEps = extractDeclaredEntrypoints(reqText, root);
  const declaredOuts = [
    ...new Set([...extractDeclaredOutputTargets(reqText), ...declaredEps.flatMap((e) => e.inlineOutputTargets || [])]),
  ];
  const reqs = extractVerifiableRequirements(reqText, route, resolvedPlats, declaredEps, declaredOuts);
  const ex = buildExamples(route, resolvedPlats, reqs);
  const defForb = [
    '仅补内部健壮性，未经明确要求不得擅自增设用户操作、开关或固定等待',
    '未经授权禁止操作或发布生产环境',
    '禁止破坏既有数据或并发窗口改动',
    '禁止跳过失败检查（SKIP/TODO）或伪造证据',
  ];
  const baseForb = [
    ...new Set([
      ...reqs.map((r) => r.forbiddenBehavior).filter(Boolean),
      ...(Array.isArray(forbidden) && forbidden.length ? forbidden : defForb),
    ]),
  ];
  if (readOnly && !baseForb.some((x) => /只读审计约束/.test(x)))
    baseForb.unshift('只读审计约束：禁止修改或删除任何被审源码');
  const snapBefore = collectProjectSourceHashes(root);
  const auditDir = resolveStudioAuditDir(root, readOnly);
  const nowIso = new Date().toISOString();
  const contract = {
    schema: 4,
    revision: 1,
    taskId,
    createdAt: nowIso,
    updatedAt: nowIso,
    plainRequest: scrubText(reqText),
    requestHistory: [{ revision: 1, at: nowIso, request: scrubText(reqText), eventId: eventId || null }],
    appliedEventIds: eventId ? [String(eventId)] : [],
    selectedPlaybook: route,
    readOnly,
    auditDir,
    declaredEntrypoints: declaredEps,
    declaredOutputTargets: declaredOuts,
    requirements: reqs,
    supersededVerifyPassHashes: [],
    visibleOutcomes: readOnly
      ? [`只读完成审计：${scrubText(reqText)}`, `被审源码 SHA-256 零变化`]
      : [`实现并验证 ${reqs.length} 项需求：${scrubText(reqText)}`],
    forbiddenActions: baseForb,
    impactedPlatforms: resolvedPlats,
    examples: {
      positive: positiveCases.length ? positiveCases : ex.positive,
      negative: negativeCases.length ? negativeCases : ex.negative,
    },
    sourceSnapshotBefore: snapBefore,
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
  writable = false,
}) {
  if (!projectDir || !taskId) throw new Error('AMEND_MISSING_PROJECT_OR_TASK');
  taskId = assertSafeTaskId(taskId);
  const addText = String(additionalRequest || '').trim();
  if (!addText) throw new Error('AMEND_MISSING_ADDITIONAL_REQUEST');
  const root = resolve(projectDir);
  const found = findExistingContract(root, taskId);
  if (!found)
    return generateOnePageContract({
      projectDir: root,
      taskId,
      plainRequest: addText,
      platforms,
      positiveCases,
      negativeCases,
      forbidden,
      eventId,
    });
  const prev = found.contract;
  const cleanAdd = scrubText(addText);
  const applied = Array.isArray(prev.appliedEventIds) ? prev.appliedEventIds : [];
  const history = Array.isArray(prev.requestHistory) ? prev.requestHistory : [];
  if (!writable && ((eventId && applied.includes(String(eventId))) || history.some((h) => h?.request === cleanAdd)))
    return {
      ok: true,
      deduplicated: true,
      contract: prev,
      jsonPath: found.jsonPath,
      mdPath: join(found.auditDir, `contract-${taskId}.md`),
      auditDir: found.auditDir,
    };
  const nextRo = writable ? false : Boolean(prev.readOnly || detectReadOnlyConstraint(addText));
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
  const prevReqs = Array.isArray(prev.requirements) ? [...prev.requirements] : [];
  const nextRev = (Number(prev.revision) || 1) + 1;
  const addedReqs = extractVerifiableRequirements(addText, nextRoute, mergedPlats, mergedEps, mergedOuts)
    .filter((r) => !prevReqs.some((er) => er.clause === r.clause))
    .map((r, i) => ({ ...r, id: `REQ-${prevReqs.length + i + 1}`, addedInRevision: nextRev, status: 'PENDING' }));
  const addEx = buildExamples(nextRoute, mergedPlats, addedReqs);
  const newForb = [
    ...addedReqs.map((r) => r.forbiddenBehavior).filter(Boolean),
    ...(Array.isArray(forbidden) ? forbidden : []),
  ];
  const basePrevForb = writable
    ? (prev.forbiddenActions || []).filter((x) => !/只读审计约束/.test(x))
    : prev.forbiddenActions || [];
  if (nextRo && !newForb.some((x) => /只读审计约束/.test(x)) && !basePrevForb.some((x) => /只读审计约束/.test(x)))
    newForb.unshift('只读审计约束：禁止修改、重命名或删除任何被审源码文件');
  const nowIso = new Date().toISOString();
  const targetDir = resolveStudioAuditDir(root, nextRo);
  const superseded = supersedeVerifyPasses(
    [found.auditDir, targetDir],
    taskId,
    nextRev,
    nowIso,
    prev.supersededVerifyPassHashes || [],
  );
  const updated = {
    ...prev,
    schema: 4,
    revision: nextRev,
    updatedAt: nowIso,
    plainRequest: `${prev.plainRequest}；【补充约束 rev${nextRev}】${cleanAdd}`,
    requestHistory: [
      ...history,
      {
        revision: nextRev,
        at: nowIso,
        request: cleanAdd,
        eventId: eventId || null,
        ...(writable ? { writableUnlocked: true } : {}),
      },
    ],
    appliedEventIds: eventId ? [...applied, String(eventId)] : applied,
    selectedPlaybook: nextRoute,
    readOnly: nextRo,
    auditDir: targetDir,
    impactedPlatforms: mergedPlats,
    declaredEntrypoints: mergedEps,
    declaredOutputTargets: mergedOuts,
    requirements: [...prevReqs, ...addedReqs],
    forbiddenActions: [...new Set([...newForb, ...basePrevForb])],
    examples: {
      positive: [...new Set([...(prev.examples?.positive || []), ...positiveCases, ...addEx.positive])],
      negative: [...new Set([...(prev.examples?.negative || []), ...negativeCases, ...addEx.negative])],
    },
    supersededVerifyPassHashes: superseded,
  };
  const { jsonPath, mdPath } = persistContract(targetDir, taskId, updated);
  recordTaskInteractionEvent({
    projectDir: root,
    taskId,
    auditDir: targetDir,
    kind: 'boss_amendment',
    detail: cleanAdd,
    eventId,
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

function readLease(coordDir, resource) {
  const safeRes = String(resource || '').replace(/[^a-zA-Z0-9._-]/g, '_');
  if (!safeRes) throw new Error('INVALID_RESOURCE');
  const locksRoot = join(resolve(coordDir), 'locks');
  const lockDir = join(locksRoot, `${safeRes}.lock`);
  const leasePath = join(lockDir, 'lease.json');
  const genPath = join(resolve(coordDir), 'generations.json');
  let cur = null;
  let gens = {};
  try {
    if (existsSync(leasePath)) cur = JSON.parse(readFileSync(leasePath, 'utf8'));
  } catch {}
  try {
    if (existsSync(genPath)) gens = JSON.parse(readFileSync(genPath, 'utf8')) || {};
  } catch {}
  return { safeRes, locksRoot, lockDir, leasePath, genPath, cur, gens };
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
    let cur = null;
    try {
      cur = JSON.parse(readFileSync(leasePath, 'utf8'));
    } catch {}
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
  let gens = {};
  try {
    if (existsSync(genPath)) gens = JSON.parse(readFileSync(genPath, 'utf8')) || {};
  } catch {}
  const generation = (Number(gens[safeRes]) || 0) + 1;
  gens[safeRes] = generation;
  atomicWriteJson(genPath, gens);
  const lease = {
    resource: safeRes,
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
  const { safeRes, leasePath, gens } = readLease(coordDir, resource);
  if (Number(gens[safeRes]) !== generation)
    throw new Error(`FENCING_TOKEN_SUPERSEDED: gen=${generation} != latest=${gens[safeRes]}`);
  if (!existsSync(leasePath)) throw new Error('LEASE_MISSING');
  const cur = JSON.parse(readFileSync(leasePath, 'utf8'));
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

const isCpDone = (cp) =>
  Boolean(
    cp &&
    typeof cp === 'object' &&
    CP_DONE_RE.test(String(cp.phase || '').trim()) &&
    !cp.unverified?.length &&
    !(cp.pendingEffects || []).some((e) => e && (e.state === 'UNKNOWN' || e.state === 'IN_FLIGHT')) &&
    (!String(cp.nextStep || '').trim() || CP_EMPTY_NEXT_RE.test(String(cp.nextStep || '').trim())),
  );

function loadCheckpointFile(root, policy) {
  const latestPath = join(root, '.audit', 'checkpoints', 'latest.json');
  const chk = checkSafeAccess('.audit/checkpoints/latest.json', root, policy, { allowAudit: true });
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
  return { ok: true, latestPath, cp };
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
  if (!lc.allowed || !hc.allowed) throw new Error(`CHECKPOINT_PATH_BLOCKED:${(!lc.allowed ? lc : hc).reason}`);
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
            files: (v.files || []).map((f) => String(f).replace(/\\/g, '/')),
            immutable: Boolean(v.immutable),
          },
    ),
    unverified: unverified.map(scrubText),
    pendingEffects: cleanEff,
    nextStep: scrubText(nextStep ?? ''),
    inheritedPermissions: { ...BASE_PERMS },
  };
  atomicWriteJson(lc.abs, record);
  appendFileSync(hc.abs, `${JSON.stringify(record)}\n`, 'utf8');
  try {
    patchTrustedProtectedSnapshot(root, [lc.abs, hc.abs]);
  } catch {}
  return { latestPath: lc.abs, record };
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
  const loaded = loadCheckpointFile(root, policy);
  if (!loaded.ok)
    throw new Error(
      loaded.kind === 'blocked'
        ? `CHECKPOINT_PATH_BLOCKED:${loaded.chk.reason}`
        : loaded.kind === 'missing'
          ? 'CHECKPOINT_MISSING'
          : `CHECKPOINT_CORRUPT:${loaded.reason}`,
    );
  const { cp } = loaded;
  const diff = diffHashMaps(cp.fileHashes, collectProjectSourceHashes(root));
  const driftedSet = new Set(diff.drifted);
  const metas = cp.verifiedMeta?.length
    ? cp.verifiedMeta
    : (cp.verified || []).map((id) => ({ id, files: [], immutable: false }));
  const skipVerified = [];
  const mustReverify = [];
  for (const e of metas) {
    const id = String(e.id || '');
    const ef = (e.files || []).map((f) => String(f).replace(/\\/g, '/')).filter(Boolean);
    (!diff.drifted.length ||
    ((e.immutable === true || ef.length > 0) &&
      !driftedSet.has(id.replace(/\\/g, '/')) &&
      !ef.some((f) => driftedSet.has(f)))
      ? skipVerified
      : mustReverify
    ).push(id);
  }
  const reconciledEffects = [];
  const unknownEffects = [];
  for (const eff of Array.isArray(cp.pendingEffects) ? cp.pendingEffects : []) {
    if (!eff || (eff.state !== 'UNKNOWN' && eff.state !== 'IN_FLIGHT')) continue;
    if (!eff.targetPath || typeof eff.targetPath !== 'string' || !eff.targetPath.trim()) {
      unknownEffects.push(eff);
      continue;
    }
    const tc = checkSafeAccess(eff.targetPath, root, policy, { allowAudit: false, allowExternal: true });
    if (!tc.allowed) {
      unknownEffects.push({
        ...eff,
        observedOnDisk: false,
        blockedByPathPolicy: true,
        doNotRepeat: true,
        reconcileReason: `EFFECT_TARGET_PATH_BLOCKED:${tc.reason}`,
      });
      continue;
    }
    if (typeof eff.receiptPath === 'string' && eff.receiptPath.trim()) {
      const rc = checkSafeAccess(eff.receiptPath, root, policy, { allowAudit: true, allowExternal: true });
      if (!rc.allowed) {
        unknownEffects.push({
          ...eff,
          observedOnDisk: false,
          blockedByPathPolicy: true,
          doNotRepeat: true,
          reconcileReason: `EFFECT_RECEIPT_PATH_BLOCKED:${rc.reason}`,
        });
        continue;
      }
      if (tc.exists && tc.lst?.isFile() && rc.exists && rc.lst?.isFile()) {
        const sha = sha256File(tc.abs);
        try {
          const rec = JSON.parse(readFileSync(rc.abs, 'utf8'));
          if (
            rec?.ok === true &&
            cp.taskId &&
            rec?.taskId === cp.taskId &&
            (!rec?.targetSha256 || String(rec.targetSha256).toLowerCase() === sha)
          ) {
            reconciledEffects.push({
              ...eff,
              reconciledState: 'ALREADY_COMPLETED_DO_NOT_REPEAT',
              verificationBasis: 'task_bound_receipt_matched',
              observedSha256: sha,
            });
            continue;
          }
        } catch {}
      }
    }
    if (tc.exists && tc.lst?.isFile()) {
      const sha = sha256File(tc.abs);
      if (typeof eff.expectedSha256 === 'string' && /^[0-9a-f]{64}$/i.test(eff.expectedSha256.trim())) {
        if (eff.expectedSha256.trim().toLowerCase() === sha)
          reconciledEffects.push({
            ...eff,
            reconciledState: 'ALREADY_COMPLETED_DO_NOT_REPEAT',
            verificationBasis: 'expected_sha256_matched',
            observedSha256: sha,
          });
        else
          unknownEffects.push({
            ...eff,
            observedOnDisk: true,
            observedSha256: sha,
            reconcileReason: 'EXPECTED_SHA256_MISMATCH',
          });
        continue;
      }
      if (
        typeof eff.expectedContent === 'string' &&
        eff.expectedContent &&
        cp.taskId &&
        eff.expectedTaskMarker === cp.taskId
      ) {
        try {
          const txt = readFileSync(tc.abs, 'utf8');
          if (txt.includes(eff.expectedContent) && txt.includes(cp.taskId)) {
            reconciledEffects.push({
              ...eff,
              reconciledState: 'ALREADY_COMPLETED_DO_NOT_REPEAT',
              verificationBasis: 'task_bound_content_matched',
              observedSha256: sha,
            });
            continue;
          }
        } catch {}
      }
      unknownEffects.push({
        ...eff,
        observedOnDisk: true,
        observedSha256: sha,
        reconcileReason: 'UNVERIFIED_EXISTING_FILE_REQUIRES_TASK_CONTENT_OR_RECEIPT_CHECK',
      });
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
  if (isCpDone(cp) && !strippedAdd)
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
