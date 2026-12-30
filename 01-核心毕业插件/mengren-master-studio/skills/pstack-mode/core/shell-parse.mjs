import { spawnSync } from 'node:child_process';
import { existsSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AUDIT_PREF,
  CODE_MARKERS,
  SUBDIRS,
  classifyProtectedRuntimeAsset,
  normalizePathKey,
  px,
  realpathSafe,
  safeReadJson,
  toSet,
  unq,
} from './fs-safety.mjs';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));

export const resFrom = (base, p) => (isAbsolute(p) ? resolve(p) : resolve(base, p));

export const cmdWord = (s) =>
  basename(px(s))
    .toLowerCase()
    .replace(/\.(?:exe|cmd|bat)$/i, '');

const walkUp = (start, limit, fn) => {
  for (let d = 0, cur = resolve(start); d < limit; d++) {
    if (fn(cur)) return;
    const par = dirname(cur);
    if (!par || par === cur) return;
    cur = par;
  }
};

const memoArr = (cache, key, build) => {
  if (cache.has(key)) return [...cache.get(key)];
  const val = build();
  if (cache.size >= 256) cache.clear();
  cache.set(key, val);
  return [...val];
};

const flagVal = (toks, i, names, ci = false) => {
  const t = ci ? toks[i].toLowerCase() : toks[i];
  for (const n of names) {
    if (t === n && toks[i + 1]) return [unq(toks[i + 1]), 1];
    if (t.startsWith(`${n}=`)) return [unq(toks[i].slice(n.length + 1)), 0];
  }
  return null;
};

export const NODE_VALUED_FLAGS = toSet(
  '-r --require --import --loader --experimental-loader --conditions -C --env-file --title --max-old-space-size --inspect-port --test-name-pattern',
);

export const SHELL_PASSIVE_CONTEXT_FIRST_WORDS = toSet('cd pushd popd set-location sl chdir export unset');

export const PS_SCRIPTBLOCK_CAPABLE_WORDS = toSet(
  'select-object select format-table ft format-list fl where-object where measure-object measure sort-object sort',
);

export const NON_BUILD_FIRST_WORDS = new Set([
  ...PS_SCRIPTBLOCK_CAPABLE_WORDS,
  ...toSet(
    'echo printf write-output rg grep select-string cat get-content head tail ls dir pwd get-process gps get-ciminstance gcim get-wmiobject gwmi ps pgrep pidof tasklist get-item gi get-childitem gci get-itemproperty gp test-path resolve-path get-filehash stat file wc which type',
  ),
]);

export const NON_BUILD_GIT_SUBCMDS = toSet('commit tag log status diff show add branch notes grep rev-parse ls-files');

const RO_GIT = toSet('status log diff show rev-parse ls-files grep describe blame shortlog');

export const SHELL_EXPLICIT_WRITE_RE =
  /(?:Set-Content|Add-Content|Out-File|Remove-Item|Clear-Content|Rename-Item|Move-Item|Copy-Item|(?:^|[\s;|&(])(?:ri|sc|ac|clc|cpi|mi|rni)\s+(?!=)|\b(?:rm|del|erase|mv|cp|tee|truncate)\b|writeFileSync|appendFileSync|unlinkSync|rmSync|\bfs(?:\.promises)?\.(?:writeFile|appendFile|unlink|rm|rename|copyFile|createWriteStream)\b|\b(?:writeFile|appendFile|unlink|rm|rename|copyFile|createWriteStream)\s*\(|sed\s+-i|open\s*\([^)\r\n]*['"][wax+][bt+]*['"]|\.write_(?:text|bytes)\s*\(|os\.(?:remove|unlink)\s*\(|shutil\.rmtree\s*\(|\[(?:System\.)?IO\.File\]::(?:WriteAllText|WriteAllBytes|AppendAllText|Delete)\b)/i;

export const SHELL_REDIRECT_RE = /(?<![=\-!<>])(?:>{1,2}|>\|)(?!=|\s*&)\s*["']?[^\s&|;]+/;

export const UNQUOTED_SHELL_META_RE = /[|&;`]|\$\(/;

const EXTRA_WRITE_RE =
  /\b(?:rmdir|rd|cpSync|renameSync|shutil\.(?:move|copy(?:2|file|tree)?))\b|\[(?:System\.)?IO\.(?:File|Directory)\]::(?:Copy|Move|Delete)\b/i;

const WIN_META_RE = /([()%!^"<>&|;, ])/g;

const WRAP = '(?:(?:env(?:\\s+[A-Za-z_]\\w*=\\S+)*|sudo|command|exec)\\s+)*';

const binPat = (b) =>
  `(?:"(?:[^"\\r\\n]*[\\\\/])?(?:${b})(?:\\.exe)?"|'(?:[^'\\r\\n]*[\\\\/])?(?:${b})(?:\\.exe)?'|(?:[^\\s"']*[\\\\/])?(?:${b})(?:\\.exe)?)`;

const POSIX_SUB_RE = new RegExp(
  `^${WRAP}${binPat('bash|sh|zsh')}\\s+(?:(?:--[A-Za-z0-9-]+|-(?!-[A-Za-z0-9])[A-Za-z0-9]+(?:\\s+(?!-[A-Za-z]*c\\b)[A-Za-z0-9_.][A-Za-z0-9_.-]*)?)\\s+)*-[A-Za-z]*c\\s+`,
  'i',
);

const WIN_SUB_RE = new RegExp(
  `^${WRAP}(?:${binPat('pwsh|powershell|cmd')}\\s+(?:(?:-[A-Za-z0-9]+(?:\\s+(?!-Command\\b|-c\\b|\\/[ck]\\b)[A-Za-z0-9_.][A-Za-z0-9_.-]*)?|\\/[A-Za-z]+(?::\\S+)?)\\s+)*(?:-Command|-c|\\/[ck])|(?:iex|invoke-expression))\\s+`,
  'i',
);

const GATE_EV_RE = new RegExp(
  `(?:${AUDIT_PREF}[^\\\\/\\s"'\`]+\\.(?:json|md)|verify-(?:pass|latest)-|delivery-qualified-|runtime-verify-|(?:frozen-candidate|gate-circuit-breaker|circuit-breaker|lessons-regression-index|remote-trust-cache)\\.json|blocker-report[^\\\\/\\s"'\`]*\\.json|\\.studio-seal\\.key|studio-gate-states|\\.audit[\\\\/](?:${SUBDIRS})[\\\\/][^\\\\/\\s"'\`]+\\.json)`,
  'i',
);

const GATE_SUBDIR_RE = new RegExp(`(?:^|[\\\\/\\s"'\`])\\.audit[\\\\/](?:${SUBDIRS})(?:[\\\\/]|$|[\\\\/\\s"'\`])`, 'i');

const GATE_DIR_RE = new RegExp(
  `(?:^|[\\\\/\\s"'\`])(?:\\.audit(?:[\\\\/](?:${SUBDIRS}))?|studio-gate-states)(?:[\\\\/]?$|[\\\\/\\s"'\`])`,
  'i',
);

const GLOBAL_HOOK_RE =
  /(?:\.gemini[\\/]config[\\/](?:hooks\.json|tools[\\/]studio-|\.studio-seal\.key|plugins[\\/]mengren-master-studio)|\.claude[\\/](?:settings\.json|tools[\\/]studio-|skills[\\/]pstack-)|\.cursor[\\/](?:hooks\.json|tools[\\/]studio-)|\.agents[\\/](?:skills[\\/]pstack-|agents[\\/]pstack-)|\.codex[\\/]skills[\\/]pstack-)/i;

const STUDIO_PROJ_RE = /(?:^|[\\/\s"'`])(?:\.agents[\\/])?studio-project\.json(?:$|[\\/\s"'`])/i;

const SENS_TAIL_RE = new RegExp(
  `^(?:(?:hooks|settings|studio-project|gate-circuit-breaker|circuit-breaker|frozen-candidate|latest|lessons-regression-index|remote-trust-cache)\\.json|\\.studio-seal\\.key|blocker-report.*\\.json|(?:${AUDIT_PREF}).*)$`,
  'i',
);

const SENS_DIR_RE = new RegExp(`^(?:\\.audit|${SUBDIRS}|studio-gate-states)$`, 'i');

const PROT_DIR_RE = /(?:^|[\\/])(?:\.audit|studio-gate-states|\.agents)[\\/]?$/i;

const DEL_H = toSet('rm del erase remove-item ri rmdir rd');

const MV_H = toSet('mv move move-item mi rename-item rni');

const CP_H = toSet('cp copy copy-item cpi');

const WR_H = toSet('set-content sc add-content ac clear-content clc out-file tee truncate sed');

const TV = '(?:TEMP|TMP|TMPDIR)';

const SAFE_TMP_RE = new RegExp(
  `^(?:process\\.env(?:\\.${TV}|\\[['"]${TV}['"]\\])|(?:os\\.)?tmpdir\\s*\\(\\s*\\)|tempfile\\.gettempdir\\s*\\(\\s*\\)|os\\.(?:environ(?:\\[['"]${TV}['"]\\]|\\.get\\s*\\(\\s*['"]${TV}['"]\\s*(?:,\\s*['"][^'"]*['"]\\s*)?\\))|getenv\\s*\\(\\s*['"]${TV}['"]\\s*\\))|\\$env:(?:TEMP|TMP)|\\[(?:System\\.)?IO\\.Path\\]::GetTempPath\\s*\\(\\s*\\))$`,
  'i',
);

const SAFE_RT_RE =
  /^(?:process\.cwd\s*\(\s*\)|__dirname|__filename|os\.getcwd\s*\(\s*\)|Path\.cwd\s*\(\s*\)|(?:path\.)?resolve\s*\(\s*\)|(?:fs\.)?mkdtempSync\s*\(|tempfile\.mkdtemp\s*\()/i;

const SCRIPT_WR_RE =
  /(?:\b(?:fs(?:\.promises)?\.)?(writeFileSync|appendFileSync|unlinkSync|rmSync|renameSync|copyFileSync|cpSync|writeFile|appendFile|unlink|rm|rename|copyFile|createWriteStream)\s*\(|\b(os\.(?:remove|unlink)|shutil\.(?:rmtree|move|copy(?:2|file|tree)?))\s*\(|\b(open)\s*\(|\.(write_text|write_bytes)\s*\(|\[(?:System\.)?IO\.(?:File|Directory)\]::(WriteAllText|WriteAllBytes|AppendAllText|Delete|Copy|Move)\s*\()/gi;

export function spawnCommandCrossPlatform(cmd, args = [], opts = {}) {
  const safeArgs = Array.isArray(args) ? args.map((a) => String(a ?? '')) : [];
  const merged = { encoding: 'utf8', windowsHide: true, maxBuffer: 67108864, timeout: 300000, ...opts };
  const cs = String(cmd ?? '');
  const needWin =
    process.platform === 'win32' &&
    !merged.shell &&
    cs.trim() &&
    (/\.(?:cmd|bat)$/i.test(cs) || /^(?:npm|npx|pnpm|pnpx|yarn|yarnpkg|corepack|gradlew|gradle)$/i.test(basename(cs)));
  let res;
  if (needWin) {
    if (/[\r\n\0]/.test(cs) || safeArgs.some((a) => /[\r\n\0]/.test(a))) {
      res = {
        pid: 0,
        output: [null, '', ''],
        stdout: '',
        stderr: '',
        status: 1,
        signal: null,
        error: Object.assign(new Error('Illegal control chars'), { code: 'EINVAL' }),
      };
    } else {
      // cmd 双轮解析，双 ^ 防 BatBadBut
      const esc = (a) =>
        `"${String(a)
          .replace(/(\\*)"/g, '$1$1\\"')
          .replace(/(\\*)$/, '$1$1')}"`
          .replace(WIN_META_RE, '^$1')
          .replace(WIN_META_RE, '^$1');
      res = spawnSync(
        process.env.ComSpec || process.env.COMSPEC || 'cmd.exe',
        ['/d', '/s', '/c', `"${[cs.replace(WIN_META_RE, '^$1'), ...safeArgs.map(esc)].join(' ')}"`],
        { ...merged, shell: false, windowsVerbatimArguments: true },
      );
    }
  } else res = spawnSync(cmd, safeArgs, merged);
  if (res?.error && res.error.code !== 'ETIMEDOUT') {
    const tag = `[SPAWN_ERROR:${res.error.code || 'UNKNOWN'}] ${res.error.message || res.error}`;
    res.stderr = res.stderr ? `${res.stderr}\n${tag}` : tag;
    if (!res.status) res.status = 1;
  }
  return res;
}

const FS_S_EXT = '\\.(?:exe|cmd|bat|ps1|sh|mjs|js|cjs|ts|py)';

const EXEC_P_RE = new RegExp(`^(?:[A-Za-z]:[\\\\/]|\\\\\\\\|\\/|\\.{1,2}[\\\\/]).+${FS_S_EXT}$`, 'i');

const EXEC_A_RE = new RegExp(`${FS_S_EXT}\\s+`, 'i');

export function quoteCommandArgs(args) {
  return !Array.isArray(args)
    ? ''
    : args
        .map((a, i) => {
          const s = String(a ?? '');
          if (!s) return '""';
          if (/^[A-Za-z0-9_./:\\@%+,=-]+$/.test(s) && !(i === 0 && /^[A-Za-z_]\w*=/.test(s))) return s;
          if (!/["'`$\r\n]/.test(s) && !s.includes('\\\\') && !s.endsWith('\\')) return `"${s}"`;
          if (!s.includes("'")) return `'${s}'`;
          return (
            s
              .split("'")
              .map((p) => (p ? `'${p}'` : ''))
              .join(`"'"`) || '""'
          );
        })
        .join(' ');
}

export function isSingleExecutablePathArg(arg, root = '') {
  const s = String(arg ?? '').trim();
  if (!s || /[\r\n;|&<>`]|^\s*["']/.test(s)) return false;
  if (root)
    try {
      const abs = resFrom(root, s);
      if (existsSync(abs) && statSync(abs).isFile()) return true;
    } catch {}
  return EXEC_P_RE.test(s) && !EXEC_A_RE.test(s);
}

export function formatCommandArgsForClassify(argv, root = '') {
  if (!Array.isArray(argv) || !argv.length) return '';
  if (argv.length > 1) return quoteCommandArgs(argv);
  const s = String(argv[0] ?? '').trim();
  return !s ? '' : isSingleExecutablePathArg(s, root) ? quoteCommandArgs([s]) : s;
}

function unquotedIdx(t, pred) {
  let q = null;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) {
      if (q === '"' && (c === '\\' || c === '`') && i + 1 < t.length) i++;
      else if (c === q) q = null;
    } else if (c === '"' || c === "'") q = c;
    else if (pred(c, i)) return i;
  }
  return -1;
}

export function stripQuotedText(cmd) {
  const t = String(cmd || '').replace(
    /<<-?\s*['"]?([A-Za-z_]\w*)['"]?[\r\n]+[\s\S]*?(?:^|[\r\n])\1(?=$|[\r\n])/g,
    ' <<EOF ',
  );
  let [out, q] = ['', null];
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) {
      if (q === '"' && (c === '\\' || c === '`') && i + 1 < t.length) i++;
      else if (c === q) [q, out] = [null, `${out}""`];
    } else if (c === '"' || c === "'") q = c;
    else out += c;
  }
  return q ? `${out}""` : out;
}

export function stripInlineShellComment(seg) {
  const t = String(seg || '');
  const idx = unquotedIdx(t, (c, i) => c === '#' && (i === 0 || /\s/.test(t[i - 1])));
  return (idx === -1 ? t : t.slice(0, idx)).trim();
}

export function tokenizeShellWords(cmdStr) {
  const t = String(cmdStr || '');
  const out = [];
  let [cur, q] = ['', null];
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) {
      if (q === '"' && c === '\\' && i + 1 < t.length && '"\\'.includes(t[i + 1])) cur += t[++i];
      else if (c === q) q = null;
      else cur += c;
    } else if (c === '"' || c === "'") q = c;
    else if (/\s/.test(c)) {
      if (cur) [out.push(cur), (cur = '')];
    } else cur += c;
  }
  if (cur) out.push(cur);
  return out;
}

const GIT_VF = toSet('-C -c --git-dir --work-tree --namespace --super-prefix --exec-path --config-env --list-cmds');

export function parseGitInvocation(argsRest) {
  const tokens = Array.isArray(argsRest) ? [...argsRest] : tokenizeShellWords(argsRest);
  const aliases = new Map();
  const addA = (kv) => {
    const eq = kv.indexOf('=');
    if (eq > 0 && kv.slice(0, eq).toLowerCase().startsWith('alias.')) {
      const [k, v] = [kv.slice(6, eq).trim().toLowerCase(), kv.slice(eq + 1).trim()];
      if (k && v) aliases.set(k, v);
    }
  };
  let idx = 0;
  for (; idx < tokens.length; idx++) {
    const t = tokens[idx];
    if (!t) continue;
    if (t === '--') {
      idx++;
      break;
    }
    if (!t.startsWith('-')) break;
    if (t === '-c' && idx + 1 < tokens.length) addA(tokens[++idx]);
    else if (t.startsWith('-c') && t.length > 2) addA(t.slice(2));
    else if (GIT_VF.has(t) && idx + 1 < tokens.length) idx++;
  }
  let [sub, subArgs, expandedShell] = [(tokens[idx] || '').toLowerCase(), tokens.slice(idx + 1), null];
  for (let d = 0; d < 3 && sub && aliases.has(sub); d++) {
    const raw = aliases.get(sub);
    if (raw.startsWith('!')) {
      [expandedShell, sub] = [[raw.slice(1).trim(), ...subArgs].filter(Boolean).join(' ').trim(), ''];
      break;
    }
    const at = tokenizeShellWords(raw);
    if (!at.length) break;
    [sub, subArgs] = [at[0].toLowerCase(), [...at.slice(1), ...subArgs]];
  }
  return { tokens, subcommand: sub, subArgs, aliases, expandedShell };
}

const SEG_CACHE = new Map();

const UNWRAP_CACHE = new Map();

export function splitShellSegments(cmdStr) {
  const t = String(cmdStr || '');
  return memoArr(SEG_CACHE, t, () => {
    const segs = [];
    let [cur, q] = ['', null];
    const flush = () => {
      if (cur.trim()) segs.push(cur.trim());
      cur = '';
    };
    for (let i = 0; i < t.length; i++) {
      const c = t[i];
      if (q) {
        cur += c;
        if (q === '"' && (c === '\\' || c === '`') && i + 1 < t.length) cur += t[++i];
        else if (c === q) q = null;
        continue;
      }
      if (c === '"' || c === "'") {
        [q, cur] = [c, cur + c];
        continue;
      }
      const two = t.slice(i, i + 2);
      if (two === '&&' || two === '||' || two === '|&') {
        flush();
        i++;
        continue;
      }
      const [prev, next] = [t[i - 1] || '', t[i + 1] || ''];
      if (
        (c === '&' && cur.trim() && (!prev || !'<>|&'.includes(prev)) && next !== '>' && next !== '&') ||
        (c === '|' && prev !== '>' && next !== '|') ||
        c === ';' ||
        c === '\n' ||
        c === '\r'
      )
        flush();
      else cur += c;
    }
    flush();
    return segs;
  });
}

export function extractSegmentHead(seg) {
  let rest = String(seg || '').trim();
  const envs = [];
  let hasSubshellGrouping = false;
  const stripGroup = () => {
    for (let k = 0; k < 8 && rest; k++) {
      if (rest[0] === '(' && rest[1] !== '(') {
        hasSubshellGrouping = true;
        rest = rest.slice(1).trimStart();
        if (rest.endsWith(')')) rest = rest.slice(0, -1).trimEnd();
      } else if (rest[0] === '{' && (rest.length === 1 || /\s/.test(rest[1]))) {
        hasSubshellGrouping = true;
        rest = rest.slice(1).trimStart();
        if (rest.endsWith('}')) rest = rest.slice(0, -1).trimEnd();
      } else if (rest[0] === '!' && rest.length > 1 && /\s/.test(rest[1])) {
        hasSubshellGrouping = true;
        rest = rest.slice(1).trimStart();
      } else break;
    }
  };
  stripGroup();
  for (let g = 0; rest && g < 64; g++) {
    const eq = rest.indexOf('=');
    let next = -1;
    if (eq > 0 && /^[A-Za-z_]\w*$/.test(rest.slice(0, eq)) && eq + 1 < rest.length) {
      let i = eq + 1;
      const q = rest[i];
      if (q === '"' || q === "'") {
        for (i++; i < rest.length; i++) {
          if (q === '"' && rest[i] === '\\' && i + 1 < rest.length) i++;
          else if (rest[i] === q) {
            i++;
            break;
          }
        }
        if (i > rest.length || (i < rest.length && !/\s/.test(rest[i]))) i = -1;
      } else while (i < rest.length && !/\s/.test(rest[i])) i++;
      if (i > 0) {
        let j = i;
        while (j < rest.length && /\s/.test(rest[j])) j++;
        if (j > i && j < rest.length) next = j;
      }
    }
    if (next > 0) {
      envs.push(rest.slice(0, next).trim());
      rest = rest.slice(next);
    } else if ((rest[0] === '&' || rest[0] === '.') && rest.length > 1 && /\s/.test(rest[1]))
      rest = rest.slice(1).trimStart();
    else break;
  }
  stripGroup();
  const envPart = envs.join(' ');
  if (!rest) return { envPart, rawHead: '', firstWord: '', argsRest: '', rest, hasSubshellGrouping };
  const idx = unquotedIdx(rest, (c) => /\s/.test(c));
  const rawHead = tokenizeShellWords(idx === -1 ? rest : rest.slice(0, idx))[0] ?? '';
  return {
    envPart,
    rawHead,
    firstWord: cmdWord(rawHead),
    argsRest: idx === -1 ? '' : rest.slice(idx).trimStart(),
    rest,
    hasSubshellGrouping,
  };
}

export function unwrapCommandWrappers(firstWord, rawHead, tokens) {
  let [tw, rth, tt] = [firstWord, rawHead, [...tokens]];
  const adv = (i) => {
    if (i >= tt.length) return false;
    rth = tt[i];
    tw = cmdWord(rth);
    tt = tt.slice(i + 1);
    return true;
  };
  for (let d = 0; d < 6; d++) {
    if (/^(?:env|command|sudo|time|exec|nohup|nice|timeout|npx|pnpx|bunx)$/.test(tw)) {
      const isEnv = /^(?:env|command|sudo|time|exec|nohup|nice|timeout)$/.test(tw);
      const vr =
        tw === 'timeout'
          ? /^(?:-[ks]|--kill-after|--signal)$/
          : tw === 'nice'
            ? /^(?:-n|--adjustment)$/
            : isEnv
              ? /^(?:-[uCSa]|--unset|--chdir|-u)$/
              : /^(?:-[pcw]|--package|--call|--prefix|--workspace)$/;
      let i = 0;
      for (; i < tt.length; i++) {
        if (tt[i] === '--') {
          i++;
          break;
        }
        if (tt[i].startsWith('-')) {
          if (vr.test(tt[i])) i++;
        } else if (tw === 'timeout' && /^\d+(?:\.\d+)?[smhd]?$/i.test(tt[i])) {
          i++;
          break;
        } else if (!(isEnv && /^[A-Za-z_]\w*=/.test(tt[i]))) break;
      }
      if (adv(i)) continue;
      break;
    }
    if (/^(?:npm|pnpm|yarn)$/.test(tw)) {
      let i = 0;
      for (; i < tt.length && tt[i].startsWith('-'); i++)
        if (/^(?:--prefix|--cwd|-C|--workspace|-w|--filter|--dir)$/.test(tt[i])) i++;
      const sub = (tt[i] || '').toLowerCase();
      if (sub === 'exec' || sub === 'dlx' || (tw === 'pnpm' && sub === 'x')) {
        let n = i + 1;
        while (n < tt.length && tt[n] === '--') n++;
        if (adv(n)) continue;
      }
    }
    break;
  }
  return { tw, rth, tt };
}

function scanSub(seg, collect) {
  const t = String(seg || '');
  const out = [];
  let q = null;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q === "'") {
      if (c === "'") q = null;
      continue;
    }
    if (q === '"') {
      if (c === '\\' && i + 1 < t.length) {
        i++;
        continue;
      }
      if (c === '`' && i + 1 < t.length) {
        if ('"$`'.includes(t[i + 1]) || /[nrt0abfvux]/i.test(t[i + 1])) {
          i++;
          continue;
        }
        if (!collect) return true;
      }
      if (c === '"') {
        q = null;
        continue;
      }
      if (!(c === '$' && t[i + 1] === '(')) continue;
    } else {
      if (c === '\\' && i + 1 < t.length && (t[i + 1] === '$' || (!collect && t[i + 1] === '`'))) {
        i++;
        continue;
      }
      if (c === "'" || c === '"') {
        q = c;
        continue;
      }
      if (!collect && c === '`') return true;
    }
    if (c === '$' && t[i + 1] === '(') {
      if (!collect) return true;
      let [d, iq, j] = [1, null, i + 2];
      for (; j < t.length && d > 0; j++) {
        const ch = t[j];
        if (iq === "'") {
          if (ch === "'") iq = null;
        } else if (iq === '"') {
          if ((ch === '\\' || ch === '`') && j + 1 < t.length) j++;
          else if (ch === '"') iq = null;
        } else if (ch === "'" || ch === '"') iq = ch;
        else if (ch === '(') d++;
        else if (ch === ')') d--;
      }
      if (d === 0) {
        const inner = t.slice(i + 2, j - 1).trim();
        if (inner) out.push(inner);
        i = j - 1;
      }
    }
  }
  return collect ? out : false;
}

export const hasShellCommandSubstitution = (seg) => scanSub(seg, false);

export const extractCommandSubstitutions = (seg) => scanSub(seg, true);

export const hasPowerShellScriptBlock = (seg) => unquotedIdx(String(seg || ''), (c) => c === '{') !== -1;

export const isSafeReadOnlySegment = (head, seg) =>
  Boolean(
    head?.firstWord &&
    NON_BUILD_FIRST_WORDS.has(head.firstWord) &&
    !hasShellCommandSubstitution(seg) &&
    !(PS_SCRIPTBLOCK_CAPABLE_WORDS.has(head.firstWord) && hasPowerShellScriptBlock(seg)),
  );

export function unwrapSubshellCommands(cmd, depth = 0, opts = {}) {
  const leafOnly = opts?.leafOnly === true;
  const run = () => {
    const out = [];
    const rawSegs = splitShellSegments(cmd).map(stripInlineShellComment).filter(Boolean);
    const vars = opts?.vars instanceof Map ? new Map(opts.vars) : new Map();
    for (const [k, v] of collectShellAssignments(rawSegs)) vars.set(k, v);
    const nextOpts = { ...opts, vars };
    const exp = (seg, sub) => {
      if (!leafOnly) out.push(seg);
      out.push(...unwrapSubshellCommands(sub, depth + 1, nextOpts));
    };

    for (const seg of rawSegs) {
      if (depth >= 3) {
        out.push(seg);
        continue;
      }
      const h = extractSegmentHead(seg);
      const { envPart, rest, firstWord: fw } = h;
      if (
        vars.size &&
        h.rawHead &&
        !/^(?:\$(?:env:)?)?[A-Za-z_]\w*\s*=/i.test(seg) &&
        /^(?:\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%)$/.test(h.rawHead)
      ) {
        const rh = resolveShellVars(h.rawHead, vars);
        if (rh && rh !== h.rawHead) {
          exp(seg, [envPart, `${rh} ${resolveShellVars(h.argsRest, vars)}`.trim()].filter(Boolean).join(' '));
          continue;
        }
      }
      if (fw === 'git') {
        const gi = parseGitInvocation(h.argsRest);
        if (gi.expandedShell) {
          exp(seg, gi.expandedShell);
          continue;
        }
      }
      if (fw === 'pwsh' || fw === 'powershell') {
        const enc = rest.match(/(?:^|\s)(?:-EncodedCommand|-enc|-ec)\s+["']?([A-Za-z0-9+/=]{8,})["']?(?=$|\s)/i);
        if (enc)
          try {
            const dec = Buffer.from(enc[1], 'base64').toString('utf16le').replace(/\0/g, '').trim();
            if (dec) {
              exp(seg, dec);
              continue;
            }
          } catch {}
      }
      if (fw === 'start-process' || fw === 'saps') {
        const toks = tokenizeShellWords(h.argsRest);
        let fp = '';
        const ap = [];
        for (let i = 0; i < toks.length; i++) {
          const t = toks[i];
          if (/^-(?:File)?Path$/i.test(t) && toks[i + 1]) fp = resolveShellVars(toks[++i], vars);
          else if (/^-(?:ArgumentList|Args)$/i.test(t) && toks[i + 1]) {
            let ra = resolveShellVars(toks[++i], vars);
            while (
              i + 1 < toks.length &&
              !toks[i + 1].startsWith('-') &&
              (ra.endsWith(',') || toks[i + 1].startsWith(','))
            )
              ra += ' ' + resolveShellVars(toks[++i], vars);
            ap.push(ra.replace(/,\s*/g, ' '));
          } else if (t.startsWith('-')) {
            if (/^-(?:WorkingDirectory|Verb|WindowStyle|RedirectStandard(?:Output|Error))$/i.test(t)) i++;
          } else if (!fp) fp = resolveShellVars(t, vars);
          else ap.push(resolveShellVars(t, vars).replace(/,\s*/g, ' '));
        }
        if (fp) {
          exp(seg, `${fp} ${ap.join(' ')}`.trim());
          continue;
        }
      }
      const expQ = (pre) => {
        let i = pre;
        while (i < rest.length && /\s/.test(rest[i])) i++;
        const q = rest[i];
        if (q !== '"' && q !== "'") return false;
        let [inner, end] = ['', -1];
        for (let j = i + 1; j < rest.length; j++) {
          const c = rest[j];
          if (q === '"' && c === '\\' && j + 1 < rest.length && '"\\$'.includes(rest[j + 1])) inner += rest[++j];
          else if (q === '"' && c === '`' && rest[j + 1] === '"') [inner, j] = [`${inner}"`, j + 1];
          else if (c === q) {
            end = j + 1;
            break;
          } else inner += c;
        }
        if (end === -1 || !inner.trim()) return false;
        const res = [envPart, `${rest.slice(0, i)}""${rest.slice(end)}`].filter(Boolean).join(' ').trim();
        if (!leafOnly) out.push(seg);
        else if (res) out.push(res);
        for (const s of extractCommandSubstitutions(res)) out.push(...unwrapSubshellCommands(s, depth + 1, nextOpts));
        out.push(...unwrapSubshellCommands(inner, depth + 1, nextOpts));
        return true;
      };
      const pm = rest.match(POSIX_SUB_RE);
      if (pm && expQ(pm[0].length)) continue;
      const wm = rest.match(WIN_SUB_RE);
      if (wm) {
        if (expQ(wm[0].length)) continue;
        const bare = rest.slice(wm[0].length).trim();
        if (bare) {
          exp(seg, bare);
          continue;
        }
      }
      out.push(seg);
      for (const s of extractCommandSubstitutions(seg)) out.push(...unwrapSubshellCommands(s, depth + 1, nextOpts));
    }
    return out;
  };
  return depth === 0 && !(opts?.vars instanceof Map)
    ? memoArr(UNWRAP_CACHE, `${leafOnly ? 'L' : 'A'}\0${String(cmd || '')}`, run)
    : run();
}

export const NODE_OPTS_RE = /(?:^|[\s;|&"'`$:(\[])NODE_OPTIONS(?:\s*=|[\s;|&"'\])]|$)/i;

const TRUST_SYN_RE =
  /(?:^|[\\/])(?:\.gemini[\\/]config[\\/](?:plugins[\\/]mengren-master-studio|tools)|\.(?:claude|cursor)[\\/]tools|mengren-master-studio|01-核心毕业插件|02-全局自动化配套层)[\\/]/i;

const firstNodeIdx = (toks) => {
  for (let i = 0; i < toks.length; i++) {
    if (!toks[i]) continue;
    if (toks[i].startsWith('-')) {
      if (toks[i] !== '--no-warnings') return -1;
      continue;
    }
    return i;
  }
  return -1;
};

const badMeta = (h, u, chk = true) =>
  (chk && (SHELL_REDIRECT_RE.test(u) || UNQUOTED_SHELL_META_RE.test(u))) ||
  NODE_OPTS_RE.test(h.envPart || '') ||
  NODE_OPTS_RE.test(u || '');

export function isTrustedNodeToolSegment(head, unquotedSeg, workspaceDir = '', opts = {}) {
  const { requireExisting = false, allowEventFlag = true, includeHostTools = true, checkMeta = true } = opts;
  if ((head.firstWord !== 'node' && head.firstWord !== 'nodejs') || badMeta(head, unquotedSeg, checkMeta)) return false;
  const toks = tokenizeShellWords(head.argsRest);
  const idx = firstNodeIdx(toks);
  if (idx === -1) return false;
  const [scriptTok, args] = [toks[idx], toks.slice(idx + 1)];
  if (
    !requireExisting &&
    (/(?:^|[\\/])\.\.(?:$|[\\/])/.test(scriptTok) || /(?:^|[\\/])(?:tmp|temp|sandbox|scratch)[\\/]/i.test(scriptTok))
  )
    return false;
  const abs = resFrom(workspaceDir ? resolve(workspaceDir) : process.cwd(), scriptTok);
  let okPath = false;
  if (!existsSync(abs)) okPath = !requireExisting && TRUST_SYN_RE.test(scriptTok);
  else {
    const cmp = (x) => (process.platform === 'win32' ? x.toLowerCase() : x);
    const f = cmp(px(realpathSafe(abs)));
    const envE = String(process.env.STUDIO_ENGINE_SCRIPT || '').trim();
    if (envE && existsSync(envE) && f === cmp(px(realpathSafe(resolve(envE))))) okPath = true;
    else {
      const gCfg =
        process.env.STUDIO_GEMINI_CONFIG_DIR ||
        join(process.env.STUDIO_GEMINI_DIR || join(homedir(), '.gemini'), 'config');
      const dirs = [
        join(gCfg, 'plugins', 'mengren-master-studio'),
        join(gCfg, 'tools'),
        resolve(THIS_DIR, '..'),
        ...(includeHostTools ? [join(homedir(), '.claude', 'tools'), join(homedir(), '.cursor', 'tools')] : []),
        ...String(process.env.STUDIO_TRUSTED_GOVERNANCE_DIRS || '')
          .split(process.platform === 'win32' ? ';' : ':')
          .filter((p) => p.trim())
          .map((p) => resolve(p.trim())),
      ];
      walkUp(resolve(THIS_DIR, '..'), 6, (cur) => {
        const [p1, p2] = [
          join(cur, '01-核心毕业插件', 'mengren-master-studio'),
          join(cur, '02-全局自动化配套层', 'tools'),
        ];
        return existsSync(p1) && existsSync(p2) ? Boolean(dirs.push(p1, p2)) : false;
      });
      okPath = dirs.some(
        (dir) =>
          existsSync(dir) && ((d) => f === d || f.startsWith(`${d}/`))(cmp(px(realpathSafe(dir))).replace(/\/+$/, '')),
      );
    }
  }
  if (!okPath) return false;
  const base = basename(px(scriptTok)).toLowerCase();
  if (base === 'studio-engine.mjs' || base === 'studio-session-start-hook.mjs') return true;
  if (base === 'studio-delivery-gate-hook.mjs')
    return (
      args.includes('--run-verified') ||
      (allowEventFlag && args.some((a) => a === '--event' || a.startsWith('--event=')))
    );
  return base === 'studio-project-bootstrap.mjs' && (args.includes('--init') || args.includes('--upgrade'));
}

export function isTrustedInstallerSegment(head, unquotedSeg) {
  if (badMeta(head, unquotedSeg)) return false;
  if (/^(?:npm|pnpm|yarn)$/.test(head.firstWord))
    return /^(?:run\s+)?(?:install:(?:studio|core|multi(?::all)?)|update|uninstall:(?:studio|multi)|rollback)(?:\s|$)/i.test(
      head.argsRest.trim(),
    );
  if (head.firstWord === 'node' || head.firstWord === 'nodejs') {
    const toks = tokenizeShellWords(head.argsRest);
    const idx = firstNodeIdx(toks);
    return idx !== -1 && /(?:^|[\\/])scripts[\\/](?:install(?:-universal)?|update|uninstall)\.mjs$/i.test(toks[idx]);
  }
  return false;
}

const assetRule = (c) =>
  !c.blocked
    ? null
    : /^(?:GLOBAL_HOOK_CONFIG|PLUGIN_INSTALL_DIR|SEAL_KEY)$/.test(c.kind)
      ? 'SHELL_TAMPER_GLOBAL_HOOKS'
      : 'SHELL_TAMPER_GATE_EVIDENCE';

function matchProtRe(s, incDir, delStudio) {
  if (GATE_EV_RE.test(s) || GATE_SUBDIR_RE.test(s) || (incDir && GATE_DIR_RE.test(s)))
    return 'SHELL_TAMPER_GATE_EVIDENCE';
  if (GLOBAL_HOOK_RE.test(s)) return 'SHELL_TAMPER_GLOBAL_HOOKS';
  if (STUDIO_PROJ_RE.test(s)) return delStudio ? 'SHELL_DELETE_STUDIO_PROJECT' : 'SHELL_TAMPER_STUDIO_PROJECT';
  return null;
}

const classifyProtected = (raw, allowDel, wsDir = '') => {
  const v = unq(raw);
  return !v ? null : assetRule(classifyProtectedRuntimeAsset(v, wsDir)) || matchProtRe(v, allowDel, allowDel);
};

function mentionsProtected(text, incDir, wsDir = '') {
  const s = String(text || '');
  const m = matchProtRe(s, incDir, true);
  if (m) return m;
  const sp = process.env.STUDIO_GATE_SEAL_KEY_FILE
    ? basename(resolve(process.env.STUDIO_GATE_SEAL_KEY_FILE)).toLowerCase()
    : '';
  if (sp && s.toLowerCase().includes(sp)) return 'SHELL_TAMPER_GLOBAL_HOOKS';
  const sd = process.env.STUDIO_GATE_STATE_DIR ? px(resolve(process.env.STUDIO_GATE_STATE_DIR)).toLowerCase() : '';
  if (sd && px(s).toLowerCase().includes(sd)) return 'SHELL_TAMPER_GATE_EVIDENCE';
  if (wsDir) {
    for (const t of tokenizeShellWords(s)) {
      const c = unq(t);
      const h = c.length > 3 && /[\\/]/.test(c) ? assetRule(classifyProtectedRuntimeAsset(c, wsDir)) : null;
      if (h) return h;
    }
  }
  return null;
}

const hasTrav = (s) => /(?:^|[\\/])\.\.(?:$|[\\/])/.test(String(s || ''));

const hasUnsafeVar = (s) =>
  /\$\{|\$\(|`|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%/.test(
    String(s || '').replace(
      /\$env:(?:TEMP|TMP)\b|%(?:TEMP|TMP)%|\$\{(?:TMPDIR|TEMP|TMP)\}|\$(?:TMPDIR|TEMP|TMP)\b/gi,
      'SAFE_TMP',
    ),
  );

function scanRedirs(seg) {
  const t = String(seg || '');
  const targets = [];
  let [out, q] = ['', null];
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) {
      out += c;
      if (q === '"' && (c === '\\' || c === '`') && i + 1 < t.length) out += t[++i];
      else if (c === q) q = null;
      continue;
    }
    if (c === '"' || c === "'") {
      [q, out] = [c, out + c];
      continue;
    }
    const [prev, next] = [i > 0 ? t[i - 1] : '', t[i + 1] || ''];
    if (c === '>' && (!prev || !'=-!<'.includes(prev)) && next !== '=') {
      if (/[0-9&*]/.test(prev) && (out.length === 1 || /\s/.test(out[out.length - 2]))) out = out.slice(0, -1);
      let j = i + 1 + (next === '>' || next === '|' ? 1 : 0);
      while (j < t.length && /\s/.test(t[j])) j++;
      if (t[j] === '&') for (j++; j < t.length && /[0-9]/.test(t[j]); j++);
      else {
        let tok = '';
        if (t[j] === '"' || t[j] === "'") {
          const rq = t[j++];
          tok += rq;
          while (j < t.length) {
            const x = t[j++];
            tok += x;
            if (rq === '"' && (x === '\\' || x === '`') && j < t.length) tok += t[j++];
            else if (x === rq) break;
          }
        } else while (j < t.length && !/[\s;|&<>]/.test(t[j])) tok += t[j++];
        const bare = unq(tok);
        if (bare && !/^(?:\/dev\/null|nul|\$null)$/i.test(bare)) targets.push(tok.trim());
      }
      out += ' ';
      i = j - 1;
      continue;
    }
    out += c;
  }
  return { targets, stripped: out.trim() };
}

export const extractShellRedirectionTargets = (seg) => scanRedirs(seg).targets;

export const stripRedirectionsFromSegment = (seg) => scanRedirs(seg).stripped;

export function evalSimpleShellExpr(rawExpr, vars) {
  let e = String(rawExpr || '').trim();
  if (/GetFolderPath\s*\(\s*['"]Desktop['"]\s*\)|SpecialFolder(?:\.|::)Desktop/i.test(e))
    return '$env:USERPROFILE/Desktop';
  e = e.replace(/^\(([\s\S]+)\)$/, '$1').trim();
  const jm = e.match(/^Join-Path\s+(.+)$/i);
  if (jm) {
    const toks = tokenizeShellWords(jm[1]);
    const ps = [];
    for (let i = 0; i < toks.length; i++) {
      if (/^-(?:Path|ChildPath|AdditionalChildPath)$/i.test(toks[i]) && toks[i + 1])
        ps.push(resolveShellVars(toks[++i], vars));
      else if (!toks[i].startsWith('-')) ps.push(resolveShellVars(toks[i], vars));
    }
    if (ps.length >= 2) return ps.map((p, i) => (i ? p.replace(/^[\\/]+/, '') : p.replace(/[\\/]+$/, ''))).join('/');
  }
  return resolveShellVars(unq(e), vars);
}

export function resolveShellVars(val, vars) {
  let out = String(val || '').trim();
  if (!out || !vars?.size) return out;
  for (let r = 0; r < 4; r++) {
    const prev = out;
    out = out.replace(/\(\s*(Join-Path\s+[^()\r\n]+)\)/gi, (_, inner) => evalSimpleShellExpr(inner, vars));
    const d = vars.get(out.toLowerCase());
    out =
      d !== undefined
        ? d
        : out.replace(/\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)|%([A-Za-z_]\w*)%/g, (m, a, b, c) =>
            vars.has(`$${(a || b || c).toLowerCase()}`) ? vars.get(`$${(a || b || c).toLowerCase()}`) : m,
          );
    if (out === prev) break;
  }
  return out;
}

export function collectShellAssignments(segments) {
  const vars = new Map();
  for (const seg of segments) {
    const t = String(seg || '').trim();
    const m =
      t.match(/^\$([A-Za-z_]\w*)\s*=\s*(.+)$/) ||
      t.match(/^set\s+["']?([A-Za-z_]\w*)=([^"'\r\n]+)["']?$/i) ||
      t.match(/^(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.+)$/);
    if (m) vars.set(`$${m[1].toLowerCase()}`, evalSimpleShellExpr(m[2], vars));
  }
  return vars;
}

export function isReadOnlyQueryCommand(cmdStr) {
  const raw = String(cmdStr || '').trim();
  if (!raw || hasShellCommandSubstitution(raw)) return false;
  const segs = splitShellSegments(raw).map(stripInlineShellComment).filter(Boolean);
  if (!segs.length) return false;
  for (const seg of segs) {
    if (extractShellRedirectionTargets(seg).length) return false;
    const h = extractSegmentHead(seg);
    if (!h.firstWord) return false;
    const u = `${h.firstWord} ${stripQuotedText(h.argsRest)}`.trim();
    if (
      SHELL_EXPLICIT_WRITE_RE.test(u) ||
      EXTRA_WRITE_RE.test(u) ||
      POSIX_SUB_RE.test(h.rest) ||
      WIN_SUB_RE.test(h.rest)
    )
      return false;
    if (isSafeReadOnlySegment(h, seg)) continue;
    if (h.firstWord === 'git') {
      const gi = parseGitInvocation(h.argsRest);
      if (
        !gi.expandedShell &&
        (RO_GIT.has(gi.subcommand) ||
          (gi.subcommand === 'branch' &&
            !gi.subArgs.some((t) => /^-(?:[dDmMf]|-delete|-move|-copy|-force)$/.test(t))) ||
          (gi.subcommand === 'tag' && gi.subArgs.some((t) => /^(?:-l|--list|-v|--verify)$/.test(t))))
      )
        continue;
    }
    return false;
  }
  return true;
}

function callArgs(t, openIdx) {
  let [d, q, cur] = [1, null, ''];
  const args = [];
  for (let i = openIdx + 1; i < t.length && d > 0; i++) {
    const c = t[i];
    if (q) {
      cur += c;
      if ((q === '"' || q === '`') && (c === '\\' || c === '`') && i + 1 < t.length) cur += t[++i];
      else if (c === q) q = null;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') q = c;
    else if ('([{'.includes(c)) d++;
    else if (')]}'.includes(c)) {
      if (--d === 0) {
        if (cur.trim()) args.push(cur.trim());
        return { args, endIdx: i + 1 };
      }
    } else if (c === ',' && d === 1) {
      args.push(cur.trim());
      cur = '';
      continue;
    }
    cur += c;
  }
  return null;
}

const tailOf = (p) => {
  const c = String(p || '')
    .trim()
    .replace(/[\\/]+$/, '');
  return c ? basename(px(c)) : '';
};

const protPre = (raw, res) => {
  for (const s of [res, raw]) {
    if (!s) continue;
    const t = unq(s);
    if (PROT_DIR_RE.test(t))
      return /(?:^|[\\/])\.agents[\\/]?$/i.test(t) ? 'SHELL_DELETE_STUDIO_PROJECT' : 'SHELL_TAMPER_GATE_EVIDENCE';
    const hit = matchProtRe(t, false, true);
    if (hit) return hit;
  }
  return null;
};

const mkEv = (r = null, pp = null, tr = false, uv = false, sb = false, tn = tailOf(r)) => ({
  r,
  st: Boolean(r) && !uv && Boolean(tn),
  tn,
  pp,
  tr,
  uv,
  sb,
});

const sensPreWr = (ev, del) =>
  Boolean(ev?.pp) &&
  (del ||
    !ev.st ||
    ev.pp !== 'SHELL_TAMPER_GATE_EVIDENCE' ||
    GATE_EV_RE.test(ev.r || '') ||
    GATE_SUBDIR_RE.test(ev.r || '') ||
    /studio-gate-states/i.test(ev.r || '') ||
    /\.json$/i.test(ev.tn) ||
    SENS_TAIL_RE.test(ev.tn));

function evalPath(rawExpr, vars, binds = null, d = 0) {
  if (d > 4) return mkEv();
  const e = String(rawExpr || '')
    .trim()
    .replace(/^\(([\s\S]+)\)$/, '$1')
    .trim();
  if (!e) return mkEv();
  if (SAFE_TMP_RE.test(e) || (SAFE_RT_RE.test(e) && !protPre(e, null)))
    return mkEv('SAFE_BASE', null, false, false, true, '');
  const s = /^[rRbBuU]["']/.test(e) ? e.slice(1) : e;
  if (s.length >= 2 && `"'${'`'}`.includes(s[0]) && s[s.length - 1] === s[0]) {
    const [q, inner] = [s[0], s.slice(1, -1)];
    let ok = !(q === '`' && inner.includes('${'));
    for (let i = 0; ok && i < inner.length; i++) {
      if ((q === '"' || q === '`') && inner[i] === '\\' && i + 1 < inner.length) i++;
      else if (inner[i] === q) ok = false;
    }
    if (ok) {
      const exp = resolveShellVars(inner.replace(/\\(["'\\])/g, '$1'), vars);
      return mkEv(exp, protPre(null, exp), hasTrav(exp), hasUnsafeVar(exp));
    }
  }
  if (/^[A-Za-z_$]\w*$/.test(e)) {
    const b = binds?.get(e);
    if (b) return { ...b };
    const sh = vars?.get(`$${e.toLowerCase()}`);
    return sh !== undefined ? mkEv(sh, protPre(null, sh), hasTrav(sh), hasUnsafeVar(sh)) : mkEv();
  }
  const jm = e.match(
    /^(?:(?:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*|require\s*\(\s*['"](?:node:)?path['"]\s*\))\.)?(?:join|resolve|Path)\s*\(/i,
  );
  if (jm) {
    const p = callArgs(e, jm[0].length - 1);
    if (p && p.endIdx === e.length && p.args.length) {
      const ps = p.args.map((a) => evalPath(a, vars, binds, d + 1));
      const partial = ps
        .map((x, i) => x.r || unq(p.args[i]))
        .filter(Boolean)
        .join('/');
      const pp = ps.map((x, i) => x.pp || protPre(p.args[i], x.r)).find(Boolean) || protPre(null, partial) || null;
      const [tr, uv] = [ps.some((x) => x.tr), ps.some((x) => x.uv)];
      if (ps.every((x) => x.r && (x.sb || x.st))) {
        const j = ps.map((x, i) => (i ? x.r.replace(/^[\\/]+/, '') : x.r.replace(/[\\/]+$/, ''))).join('/');
        return mkEv(j, pp || protPre(null, j), tr || hasTrav(j), uv || hasUnsafeVar(j));
      }
      return mkEv(null, pp, tr, false, false, ps[ps.length - 1]?.tn || '');
    }
  }
  if (e.startsWith('`') && e.endsWith('`')) {
    let [out, pp, tr, uv] = ['', null, false, false];
    for (const tm of e.slice(1, -1).matchAll(/\$\{([^}]+)\}|([^$]+|\$(?!\{))/g)) {
      if (tm[1] !== undefined) {
        const sub = evalPath(tm[1].trim(), vars, binds, d + 1);
        pp ||= sub.pp || protPre(tm[1].trim(), sub.r);
        tr ||= sub.tr;
        uv ||= sub.uv;
        if (!sub.r) return mkEv(null, pp, tr);
        out += sub.r;
      } else if (tm[2]) out += tm[2];
    }
    return mkEv(out, pp, tr || hasTrav(out), uv || hasUnsafeVar(out));
  }
  return mkEv(null, protPre(e, null));
}

function shellWrTargets(fw, segNoRedir, vars) {
  const toks = tokenizeShellWords(
    extractSegmentHead(segNoRedir).argsRest.replace(
      /\(\s*(Join-Path\s+[^()\r\n]+)\)/gi,
      (_, inner) => `"${evalSimpleShellExpr(inner, vars).replace(/"/g, '\\"')}"`,
    ),
  );
  const [tRe, eRe, sRe] = CP_H.has(fw)
    ? [
        /^(?:-Destination(?:Path)?|-Dest|-t|--target-directory)$/i,
        /^(?:--target-directory|-Destination(?:Path)?)=.+$/i,
        /^(?:-(?:Literal)?Path|-Source|-Filter|-Include|-Exclude|-Encoding)$/i,
      ]
    : MV_H.has(fw)
      ? [
          /^(?:-(?:Literal)?Path|-Destination|-NewName)$/i,
          /^(?:-(?:Literal)?Path|-Destination|-NewName)=.+$/i,
          /^-(?:Filter|Include|Exclude)$/i,
        ]
      : fw === 'sed'
        ? [/^(?:-e|-f|--expression|--file)$/i]
        : [
            /^-(?:Literal|File)?Path$/i,
            /^-(?:Literal|File)?Path=.+$/i,
            /^(?:-Value|-Encoding|-Filter|-Include|-Exclude|-Width|-s|--size)$/i,
          ];
  const [taken, pos] = [[], []];
  let src = false;
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (tRe?.test(t) && toks[i + 1]) taken.push(toks[++i]);
    else if (eRe?.test(t)) taken.push(t.slice(t.indexOf('=') + 1));
    else if (sRe?.test(t)) {
      if (/^(?:-(?:Literal)?Path|-Source)$/i.test(t)) src = true;
      i++;
    } else if (!t.startsWith('-')) pos.push(t);
  }
  if (CP_H.has(fw))
    return taken.length ? taken : pos.length >= 2 ? [pos[pos.length - 1]] : src && pos.length === 1 ? [pos[0]] : [];
  if (MV_H.has(fw)) return [...taken, ...pos];
  if (fw === 'sed') return taken.length ? pos : pos.slice(1);
  return taken.length ? taken : /^(?:set-content|sc|add-content|ac)$/.test(fw) ? pos.slice(0, 1) : pos;
}

export function detectShellProtectedWriteTamper(cmdStr, opts = {}) {
  const raw = String(cmdStr || '').trim();
  if (!raw) return { tampered: false };
  const wsDir = typeof opts?.workspaceDir === 'string' ? opts.workspaceDir : '';
  const leafSegs = unwrapSubshellCommands(raw, 0, { leafOnly: true });
  const vars = collectShellAssignments(leafSegs);
  const hit = (rule, detail) => ({ tampered: true, rule, detail });

  for (const seg of leafSegs) {
    const h = extractSegmentHead(seg);
    const uSeg = h.firstWord ? `${h.firstWord} ${stripQuotedText(h.argsRest)}`.trim() : stripQuotedText(seg);
    if (isTrustedNodeToolSegment(h, uSeg, wsDir)) continue;

    const expSeg = resolveShellVars(seg, vars);
    const isInst = isTrustedInstallerSegment(h, uSeg);
    const okR = (r) => (r && !(r === 'SHELL_TAMPER_GLOBAL_HOOKS' && isInst) ? r : null);
    const mRule = (incDir, withWs = true) =>
      mentionsProtected(expSeg, incDir, withWs ? wsDir : '') || mentionsProtected(seg, incDir, withWs ? wsDir : '');

    const rM = okR(mRule(false));
    for (const rt of extractShellRedirectionTargets(seg)) {
      if (hasShellCommandSubstitution(rt) && rM) return hit(rM, rt);
      const expRt = unq(resolveShellVars(rt, vars));
      const pHit = okR(classifyProtected(expRt, false, wsDir));
      if (pHit) return hit(pHit, expRt);
      if ((hasUnsafeVar(expRt) || hasTrav(expRt)) && rM) return hit(rM, expRt);
    }

    const fw = h.firstWord;
    const isDelMv = DEL_H.has(fw) || MV_H.has(fw);
    const isShWr = isDelMv || CP_H.has(fw) || WR_H.has(fw);
    const isEval =
      /^(?:node|python3?|py)$/.test(fw) &&
      /(?:^|\s)(?:-e|--eval|-p|--print|-c)(?:\s|$)/.test(stripQuotedText(h.argsRest));
    SCRIPT_WR_RE.lastIndex = 0;
    const hasCall = SCRIPT_WR_RE.test(seg);
    SCRIPT_WR_RE.lastIndex = 0;

    if (isSafeReadOnlySegment(h, seg) && !hasCall) continue;
    if (fw === 'git') {
      const gi = parseGitInvocation(h.argsRest);
      if (!gi.expandedShell && (NON_BUILD_GIT_SUBCMDS.has(gi.subcommand) || RO_GIT.has(gi.subcommand))) continue;
    }
    if (!(isEval ? hasCall : SHELL_EXPLICIT_WRITE_RE.test(uSeg) || EXTRA_WRITE_RE.test(uSeg) || hasCall)) continue;

    if (isShWr && !hasCall && !isEval) {
      const shR = okR(mRule(isDelMv));
      if (!shR) continue;
      if (hasShellCommandSubstitution(seg)) return hit(shR, 'command_substitution');
      const targets = shellWrTargets(fw, stripRedirectionsFromSegment(seg), vars);
      if (!targets.length) return hit(shR, 'unresolved_write_target');
      for (const t of targets) {
        const exp = unq(resolveShellVars(t, vars));
        if (!exp || hasTrav(exp) || hasUnsafeVar(exp)) return hit(shR, exp || t);
        const pHit = okR(classifyProtected(exp, isDelMv, wsDir));
        if (pHit) return hit(pHit, exp);
      }
      continue;
    }

    let body = seg;
    if (/^(?:node|python3?|py)$/.test(fw)) {
      const toks = tokenizeShellWords(h.argsRest);
      const ps = [];
      for (let i = 0; i < toks.length; i++) if (/^(?:-e|--eval|-c)$/.test(toks[i]) && toks[i + 1]) ps.push(toks[++i]);
      if (ps.length) body = ps.join('\n');
    }
    const binds = new Map();
    for (const st of body.split(/[;\r\n]+/)) {
      const m = st
        .trim()
        .replace(/^(?:const|let|var)\s+/, '')
        .match(/^([A-Za-z_$]\w*)\s*=(?!=)\s*([\s\S]+)$/);
      if (
        m &&
        !/^(?:if|for|while|return|import|export|from|function|class|async|await)$/.test(m[1]) &&
        m[2].trim() &&
        !m[2].trim().startsWith('>')
      )
        binds.set(m[1], evalPath(m[2].trim(), vars, binds, 0));
    }
    const checks = [];
    let parseOk = true;
    for (let m; (m = SCRIPT_WR_RE.exec(body)) !== null;) {
      const fn = (m[1] || m[2] || m[3] || m[4] || m[5] || '').toLowerCase();
      const p = callArgs(body, m.index + m[0].length - 1);
      if (!p) {
        parseOk = false;
        break;
      }
      if (fn === 'write_text' || fn === 'write_bytes') {
        const pre = body.slice(0, m.index).trimEnd();
        let rec = '';
        if (pre.endsWith(')')) {
          let [d, s] = [0, pre.length - 1];
          for (; s >= 0; s--)
            if (pre[s] === ')') d++;
            else if (pre[s] === '(' && --d === 0) break;
          while (s > 0 && /[A-Za-z0-9_.]/.test(pre[s - 1])) s--;
          rec = pre.slice(s).trim();
        } else rec = pre.match(/([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)$/)?.[1] || '';
        checks.push({ expr: rec, del: false });
      } else if (fn === 'open') {
        const mode = p.args[1] || p.args.find((a) => /^mode\s*=/i.test(a)) || '';
        if (mode && /['"][wax+][bt+]*['"]/.test(mode)) checks.push({ expr: p.args[0] || '', del: false });
      } else if (/^(?:rename(?:sync)?|shutil\.move|move)$/.test(fn))
        checks.push({ expr: p.args[0] || '', del: true }, { expr: p.args[1] || '', del: true });
      else if (/^(?:copyfile(?:sync)?|cpsync|shutil\.copy|copy)/.test(fn))
        checks.push({ expr: p.args[1] || '', del: false });
      else
        checks.push({
          expr: p.args[0] || '',
          del: /^(?:unlink(?:sync)?|rm(?:sync)?|os\.(?:remove|unlink)|shutil\.rmtree|delete)$/.test(fn),
        });
    }
    const segR = okR(mRule(parseOk && checks.some((c) => c.del), false));
    if (segR && hasShellCommandSubstitution(seg)) return hit(segR, 'command_substitution');
    if (!parseOk || !checks.length) {
      if (segR) return hit(segR, 'unproven_script_write');
      continue;
    }
    const hasAud = GATE_DIR_RE.test(body) || GATE_DIR_RE.test(expSeg);
    for (const c of checks) {
      const ev = evalPath(c.expr, vars, binds, 0);
      const pHit = ev.r ? okR(classifyProtected(ev.r, c.del, wsDir)) : null;
      if (pHit) return hit(pHit, ev.r || c.expr);
      if (sensPreWr(ev, c.del) && okR(ev.pp)) return hit(ev.pp, ev.r || c.expr);
      if (ev.st && !ev.tr && !ev.pp) continue;
      if (
        !ev.r &&
        /\b(?:process\.(?:env|argv)|os\.environ|sys\.argv)\b/.test(c.expr) &&
        (/\.json$/i.test(ev.tn) || SENS_TAIL_RE.test(ev.tn))
      )
        return hit('SHELL_TAMPER_GATE_EVIDENCE', c.expr);
      const safe = Boolean(
        ev.st &&
        !ev.tr &&
        !sensPreWr(ev, c.del) &&
        !SENS_TAIL_RE.test(ev.tn) &&
        !(c.del && SENS_DIR_RE.test(ev.tn)) &&
        classifyProtected(ev.r, c.del) === null,
      );
      const chkR = okR(mRule(c.del) || (hasAud && !safe ? 'SHELL_TAMPER_GATE_EVIDENCE' : null));
      if (chkR && !safe) return hit(chkR, c.expr || 'dynamic_write_arg');
    }
  }
  return { tampered: false };
}

const SCRIPT_H = toSet('node tsx ts-node deno bun python python3 py pwsh powershell bash sh zsh');

const CD_H = toSet('cd chdir set-location sl pushd push-location');

export const FS_SCRIPT_EXT_RE = /\.(?:mjs|cjs|js|ts|py|ps1|sh|bat|cmd)$/i;

function findScriptArg(toks, skipNodeFlags = false) {
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (/^(?:-e|--eval|-c|-Command|-EncodedCommand)$/.test(t)) break;
    if (/^(?:-File|-f)$/i.test(t) && toks[i + 1]) return unq(toks[i + 1]);
    if (t.startsWith('-')) {
      if (skipNodeFlags && NODE_VALUED_FLAGS.has(t)) i++;
      continue;
    }
    const c = unq(t);
    return FS_SCRIPT_EXT_RE.test(c) ? c : '';
  }
  return '';
}

export function extractTargetWorkspacesFromCommand(cmdStr, baseCwd = process.cwd()) {
  const raw = String(cmdStr || '').trim();
  if (!raw) return [];
  const startCwd = resolve(baseCwd || process.cwd());
  let curDir = startCwd;
  const found = new Map();
  const addDir = (p, base = curDir) => {
    const start = p ? resFrom(base, unq(p)) : '';
    if (!start || !existsSync(start)) return;
    walkUp(start, 8, (cur) => {
      if (!CODE_MARKERS.some((m) => existsSync(join(cur, m)))) return false;
      found.set(normalizePathKey(cur), found.get(normalizePathKey(cur)) || cur);
      return true;
    });
  };

  for (const seg of unwrapSubshellCommands(raw, 0, { leafOnly: true })) {
    const { firstWord: fw, argsRest } = extractSegmentHead(seg);
    if (!fw) continue;
    const toks = tokenizeShellWords(argsRest);
    if (CD_H.has(fw)) {
      let target = '';
      for (let i = 0; i < toks.length && !target; i++) {
        const v = flagVal(toks, i, ['-path', '-literalpath'], true);
        if (v) target = v[0];
        else if (toks[i] !== '/d' && !toks[i].startsWith('-')) target = unq(toks[i]);
      }
      if (target && target !== '-') addDir((curDir = resFrom(curDir, target)));
    } else if (fw === 'git') {
      let gc = curDir;
      for (let i = 0; i < toks.length; i++) {
        const t = toks[i];
        if (t === '-C' && toks[i + 1]) addDir((gc = resFrom(gc, unq(toks[++i]))));
        else if (t.startsWith('-C') && t.length > 2) addDir((gc = resFrom(gc, unq(t.slice(2)))));
        else {
          const wt = flagVal(toks, i, ['--work-tree']);
          const gd = flagVal(toks, i, ['--git-dir']);
          if (wt) [i] = [i + wt[1], addDir(wt[0], gc)];
          else if (gd) {
            i += gd[1];
            const a = resFrom(gc, gd[0]);
            addDir(basename(a).toLowerCase() === '.git' ? dirname(a) : a);
          } else if (!t.startsWith('-')) break;
        }
      }
      addDir(gc);
    } else if (/^(?:npm|pnpm|yarn|cargo)$/.test(fw)) {
      const fl = fw === 'cargo' ? ['--manifest-path'] : ['--prefix', '-C', '--cwd'];
      for (let i = 0; i < toks.length; i++) {
        const v = flagVal(toks, i, fl);
        if (v) [i] = [i + v[1], addDir(fw === 'cargo' ? dirname(resFrom(curDir, v[0])) : v[0])];
      }
      addDir(curDir);
    } else {
      if (SCRIPT_H.has(fw)) {
        const sc = findScriptArg(toks);
        const a = sc ? resFrom(curDir, sc) : '';
        if (a && existsSync(a)) addDir(dirname(a));
      }
      if (curDir !== startCwd) addDir(curDir);
    }
  }
  return [...found.values()];
}

const NOISE_F = toSet(
  '--run-id --runid --id --tag --label --trace-id --attempt --retry --name --case-id --out -o --output --report --json-out --log --log-file --artifact --artifacts-dir --screenshot-dir --evidence --timeout --timeout-ms --wait --delay --sleep --poll --interval --retries --max-retries --workers --concurrency',
);

const TGT_F = toSet('--server --host --url --endpoint --base-url --target --env --cluster --node --port --addr --ip');

const V_SCR_RE =
  /(?:^|\/)(?:(?:verify|audit|accept|robot|e2e|probe|smoke|check|test)[-_a-z0-9]*|[a-z0-9_-]*[-_](?:robot|accept|verify|audit|e2e|probe|smoke))\.(?:mjs|cjs|js|ts|py|sh|ps1)$/i;

const V_CMD_RE =
  /\b(?:playwright\s+test|cypress\s+run|pytest|vitest|jest|mocha|cargo\s+test|go\s+test|flutter\s+(?:test|drive)|node\s+[^\r\n]*--test\b|(?:npm|pnpm|yarn)\s+(?:run\s+)?(?:test|(?:verify|robot|accept|e2e)(?::\S+)?))\b/i;

const PLAT_HINT_RE =
  /(?:^|[^a-z0-9])(?:(android|mobile|apk|adb)|(desktop|windows|win32|tauri|electron)|(server|backend|api)|(web|browser))(?=$|[^a-z0-9])/;

export function isPassiveContextOrAssignSegment(seg) {
  const t = String(seg || '').trim();
  if (!t || /^\$(?:env:)?[A-Za-z_]\w*\s*=/i.test(t) || /^[A-Za-z_]\w*=(?:"[^"]*"|'[^']*'|[^\s;|&]*)$/.test(t))
    return true;
  const fw = extractSegmentHead(t).firstWord;
  return !fw || SHELL_PASSIVE_CONTEXT_FIRST_WORDS.has(fw);
}

export function extractEarlyStopIdentity(cmdStr, profile = null, workspaceDir = '', opts = {}) {
  const empty = { key: '', exactSig: '', kind: 'command', coreTarget: '', platform: '', scope: '' };
  const leafs = (c) =>
    unwrapSubshellCommands(c, 0, { leafOnly: true })
      .map(stripInlineShellComment)
      .map(stripRedirectionsFromSegment)
      .filter((s) => s && !isPassiveContextOrAssignSegment(s));
  const rawSegs = leafs(String(cmdStr || '').trim());
  if (!rawSegs.length) return empty;
  let [fromRv, scope, platform] = [
    false,
    String(opts?.scopeHint || '')
      .trim()
      .toLowerCase(),
    String(opts?.platformHint || '')
      .trim()
      .toLowerCase(),
  ];
  const expSegs = [];
  const wsAbs = workspaceDir ? resolve(workspaceDir) : '';
  const pkgScripts = wsAbs ? safeReadJson(join(wsAbs, 'package.json'), null)?.scripts : null;

  for (const seg of rawSegs) {
    const h = extractSegmentHead(seg);
    if (!h.firstWord) continue;
    let [fw, toks] = [h.firstWord, tokenizeShellWords(h.argsRest)];
    const rv = toks.indexOf('--run-verified');
    if (rv !== -1) {
      fromRv = true;
      const dd = toks.indexOf('--', rv + 1);
      const own = dd === -1 ? toks.slice(rv + 1) : toks.slice(rv + 1, dd);
      for (let i = 0; i < own.length; i++) {
        const pf = flagVal(own, i, ['--platform']);
        const sf = flagVal(own, i, ['--scope']);
        if (pf) [platform, i] = [pf[0].toLowerCase(), i + pf[1]];
        else if (sf) [scope, i] = [sf[0].toLowerCase(), i + sf[1]];
      }
      if (dd !== -1 && dd + 1 < toks.length) {
        const inn = toks.slice(dd + 1);
        const idx = inn.findIndex((x) => !/^[A-Za-z_]\w*=/.test(x));
        if (idx !== -1) [fw, toks] = [cmdWord(inn[idx]), inn.slice(idx + 1)];
      }
    }
    let pkgExp = null;
    if (pkgScripts && /^(?:npm|pnpm|yarn)$/.test(fw) && toks.length) {
      const [name, ri] =
        toks[0] === 'run' && toks[1]
          ? [toks[1], 2]
          : toks[0] === 'test'
            ? ['test', 1]
            : fw !== 'npm' && !toks[0].startsWith('-') && typeof pkgScripts[toks[0]] === 'string'
              ? [toks[0], 1]
              : ['', -1];
      if (name && typeof pkgScripts[name] === 'string' && pkgScripts[name].trim())
        pkgExp = [pkgScripts[name].trim(), ...toks.slice(ri).filter((t, i) => !(i === 0 && t === '--'))].join(' ');
    }
    if (pkgExp)
      for (const sub of leafs(pkgExp)) {
        const sh = extractSegmentHead(sub);
        if (sh.firstWord) expSegs.push({ fw: sh.firstWord, toks: tokenizeShellWords(sh.argsRest) });
      }
    else expSegs.push({ fw, toks });
  }
  if (!expSegs.length) return empty;

  const wsN = wsAbs ? px(wsAbs) : '';
  const normTok = (tok, normNum = true) => {
    let out = String(tok || '').trim();
    if (!out) return '';
    if (wsAbs && isAbsolute(out)) {
      const tokN = px(resolve(out));
      if (
        process.platform === 'win32'
          ? tokN.toLowerCase().startsWith(`${wsN.toLowerCase()}/`)
          : tokN.startsWith(`${wsN}/`)
      )
        out = px(relative(wsAbs, resolve(out)));
    }
    out = px(out)
      .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<UUID>')
      .replace(/(?:\$env:(?:TEMP|TMP)|%(?:TEMP|TMP)%|\/tmp|appdata\/local\/temp)\/[^\s"']+/gi, '<TMP>')
      .replace(/\b(?:\d{4}-\d{2}-\d{2}(?:[T_ ]\d{2}[:_-]?\d{2}(?:[:_-]?\d{2})?(?:\.\d+)?Z?)?|\d{10,13})\b/g, '<TS>');
    return normNum &&
      !/[/.]/.test(out) &&
      !out.startsWith('-') &&
      !/^(?:python3|webview2|es\d+|sha256|sha512|utf8|v\d+)$/i.test(out)
      ? out.replace(/^([a-z][a-z0-9_-]*[a-z_-])\d+$/i, '$1<N>')
      : out;
  };

  const fullJoined = expSegs.map((s) => [s.fw, ...s.toks.map((t) => normTok(t, false))].join(' ')).join(' && ');
  let scrTgt = '';
  for (const s of expSegs) {
    const sc = SCRIPT_H.has(s.fw) && s.fw !== 'deno' && s.fw !== 'bun' ? findScriptArg(s.toks, true) : '';
    if (sc) {
      scrTgt = normTok(sc, false).toLowerCase();
      break;
    }
  }

  const flat = (v) =>
    typeof v === 'string' && v.trim()
      ? [v.trim().toLowerCase()]
      : Array.isArray(v)
        ? v.flatMap(flat)
        : v && typeof v === 'object'
          ? Object.values(v).flatMap(flat)
          : [];
  const profStrs = profile?.commands
    ? 'verify fullAccept accept robot fullAcceptByPlatform'.split(' ').flatMap((k) => flat(profile.commands[k]))
    : [];
  const isVerify =
    fromRv ||
    V_CMD_RE.test(fullJoined) ||
    (scrTgt && V_SCR_RE.test(scrTgt)) ||
    profStrs.some((vs) => fullJoined.toLowerCase().includes(vs));

  const exactSig = expSegs
    .map((s) => {
      const out = [];
      for (let i = 0; i < s.toks.length; i++) {
        const tok = s.toks[i];
        const eq = tok.indexOf('=');
        const fl = (eq !== -1 ? tok.slice(0, eq) : tok).toLowerCase();
        if (fl === '--platform') {
          const v = eq !== -1 ? tok.slice(eq + 1) : s.toks[++i] || '';
          if (!platform && v) platform = v.toLowerCase();
          if (!isVerify) out.push('--platform', normTok(v));
        } else if (NOISE_F.has(fl) || (isVerify && TGT_F.has(fl))) {
          if (eq === -1 && i + 1 < s.toks.length && !s.toks[i + 1].startsWith('-')) i++;
        } else out.push(normTok(tok));
      }
      return [s.fw, ...out].join(' ').trim();
    })
    .join(' && ')
    .replace(/\s+/g, ' ')
    .trim();

  const coreTarget = isVerify ? scrTgt || exactSig.toLowerCase() : exactSig;
  if (!platform && isVerify) {
    const pm = (scrTgt || coreTarget).toLowerCase().match(PLAT_HINT_RE);
    platform = pm ? (pm[1] ? 'android' : pm[2] ? 'desktop' : pm[3] ? 'server' : 'web') : 'any';
  }
  const np = platform === 'all' || platform === 'full-accept' ? 'any' : platform || (isVerify ? 'any' : '');
  return {
    key: isVerify ? `verify::${coreTarget}::${np || 'any'}` : exactSig,
    exactSig,
    kind: isVerify ? 'verify' : 'command',
    coreTarget,
    platform: np,
    scope,
  };
}
