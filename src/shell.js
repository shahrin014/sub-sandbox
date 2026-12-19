// Minimal POSIX-shell scanner: splits a command string into simple commands,
// unwraps transparent wrappers, and flags tokens whose final value cannot be
// known statically (expansions, substitutions, globs). It is deliberately
// conservative: anything it cannot parse raises, and callers fail closed
// when the input mentions a guarded command.

export class ShellParseError extends Error {}

const KEYWORDS = new Set([
  "if", "then", "else", "elif", "fi", "do", "done", "while", "until",
  "for", "in", "case", "esac", "{", "}", "!", "[[", "]]",
]);

const BUILTINS_NOEXEC = new Set([
  "cd", "echo", "printf", "export", "local", "declare", "readonly", "set",
  "unset", "shift", "umask", "alias", "unalias", "test", "[", "true",
  "false", ":", "pwd", "exit", "return", "break", "continue", "wait",
  "jobs", "fg", "bg", "kill", "let", "hash", "type", "command",
]);

export function tokenText(tok) {
  return typeof tok === "string" ? tok : tok.value;
}

export function basenameOf(p) {
  const s = String(p).replaceAll("\\", "/");
  const parts = s.split("/").filter((x) => x.length > 0);
  return parts.length ? parts[parts.length - 1] : s;
}

// Expand leading ~/ or $HOME/${HOME} using the supplied env (plugin process
// env). Returns {value, dynamic}.
export function expandHomePrefix(value, env = process.env) {
  if (typeof value !== "string") return { value, dynamic: true };
  if (value === "~" || value.startsWith("~/")) {
    if (env.HOME) return { value: env.HOME + value.slice(1), dynamic: false };
    return { value, dynamic: true };
  }
  if (value === "$HOME" || value.startsWith("$HOME/")) {
    if (env.HOME) return { value: env.HOME + value.slice(5), dynamic: false };
    return { value, dynamic: true };
  }
  if (value === "${HOME}" || value.startsWith("${HOME}/")) {
    if (env.HOME) return { value: env.HOME + value.slice(7), dynamic: false };
    return { value, dynamic: true };
  }
  return { value, dynamic: false };
}

// Normalize an argv0-ish token for guard comparison: expand home, drop
// leading ./ segments.
export function normalizeCommandPath(value, env = process.env) {
  let v = String(value).replaceAll("\\", "/");
  const home = expandHomePrefix(v, env);
  v = home.value.replaceAll("\\", "/");
  while (v.startsWith("./")) v = v.slice(2);
  return v;
}

function decodeAnsiC(raw) {
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i];
    if (c !== "\\" || i + 1 >= raw.length) { out += c; continue; }
    const n = raw[++i];
    switch (n) {
      case "n": out += "\n"; break;
      case "t": out += "\t"; break;
      case "r": out += "\r"; break;
      case "a": out += "\x07"; break;
      case "b": out += "\b"; break;
      case "e": case "E": out += "\x1b"; break;
      case "f": out += "\f"; break;
      case "v": out += "\v"; break;
      case "\\": out += "\\"; break;
      case "'": out += "'"; break;
      case '"': out += '"'; break;
      case "?": out += "?"; break;
      case "x": {
        let hex = "";
        while (hex.length < 2 && i + 1 < raw.length && /[0-9a-fA-F]/.test(raw[i + 1])) hex += raw[++i];
        out += hex ? String.fromCharCode(parseInt(hex, 16)) : "x";
        break;
      }
      case "u": {
        let hex = "";
        while (hex.length < 4 && i + 1 < raw.length && /[0-9a-fA-F]/.test(raw[i + 1])) hex += raw[++i];
        out += hex ? String.fromCodePoint(parseInt(hex, 16)) : "u";
        break;
      }
      case "U": {
        let hex = "";
        while (hex.length < 8 && i + 1 < raw.length && /[0-9a-fA-F]/.test(raw[i + 1])) hex += raw[++i];
        out += hex ? String.fromCodePoint(parseInt(hex, 16)) : "U";
        break;
      }
      default:
        if (/[0-7]/.test(n)) {
          let oct = n;
          while (oct.length < 3 && i + 1 < raw.length && /[0-7]/.test(raw[i + 1])) oct += raw[++i];
          out += String.fromCharCode(parseInt(oct, 8));
        } else out += n;
    }
  }
  return out;
}

// Capture a balanced (...) group starting at s[start] === '('.
// Returns {inner, end} where end is index just past the matching ')'.
function captureBalanced(s, start) {
  let depth = 0;
  let i = start;
  while (i < s.length) {
    const c = s[i];
    if (c === "\\") { i += 2; continue; }
    if (c === "'") {
      const j = s.indexOf("'", i + 1);
      if (j === -1) throw new ShellParseError("unterminated single quote in substitution");
      i = j + 1; continue;
    }
    if (c === '"') {
      i++;
      while (i < s.length && s[i] !== '"') { if (s[i] === "\\") i++; i++; }
      if (i >= s.length) throw new ShellParseError("unterminated double quote in substitution");
      i++; continue;
    }
    if (c === "(") depth++;
    else if (c === ")") {
      depth--;
      if (depth === 0) return { inner: s.slice(start + 1, i), end: i + 1 };
    }
    i++;
  }
  throw new ShellParseError("unterminated ( in substitution");
}

function captureBacktick(s, start) {
  let i = start + 1;
  while (i < s.length) {
    if (s[i] === "\\") { i += 2; continue; }
    if (s[i] === "`") return { inner: s.slice(start + 1, i), end: i + 1 };
    i++;
  }
  throw new ShellParseError("unterminated backtick substitution");
}

// Parse a shell command string into a flat list of simple commands.
// Subshells and substitutions contribute their own simple commands (tagged
// via `via`); redirects are stripped from argv but kept on the command.
// Throws ShellParseError on unterminated constructs.
export function parseShell(input, env = process.env) {
  const s = String(input);
  const commands = [];
  const nested = []; // commands from subshells/substitutions, in order found
  let tokens = [];
  let redirects = [];
  let cur = null; // {value, dynamic, subs, started, tilde}
  let expectingRedirect = null; // operator string awaiting its target token
  let pendingHeredocs = []; // [{delim, stripTabs}]

  const startToken = () => {
    if (!cur) cur = { value: "", dynamic: false, subs: [], started: false, tilde: false };
  };
  const endToken = () => {
    if (!cur || !cur.started) { cur = null; return; }
    let value = cur.value;
    let dynamic = cur.dynamic;
    if (cur.tilde) {
      const ex = expandHomePrefix("~" + value.slice(1), env);
      value = ex.value; dynamic = dynamic || ex.dynamic;
    }
    const tok = { value, dynamic, subs: cur.subs };
    if (expectingRedirect) {
      redirects.push({ op: expectingRedirect, target: tok });
      if ((expectingRedirect === "<<" || expectingRedirect === "<<-") && !tok.dynamic) {
        pendingHeredocs.push({ delim: tok.value, stripTabs: expectingRedirect === "<<-" });
      }
      expectingRedirect = null;
    } else {
      tokens.push(tok);
    }
    cur = null;
  };
  const flushCommand = () => {
    endToken();
    if (tokens.length || redirects.length) {
      commands.push({ tokens, redirects, via: null });
    }
    tokens = []; redirects = []; expectingRedirect = null;
  };
  const consumeHeredocs = (idx) => {
    let i = idx;
    for (const h of pendingHeredocs) {
      while (i <= s.length) {
        const nl = s.indexOf("\n", i);
        const line = nl === -1 ? s.slice(i) : s.slice(i, nl);
        const cmp = h.stripTabs ? line.replace(/^\t+/, "") : line;
        i = nl === -1 ? s.length + 1 : nl + 1;
        if (cmp === h.delim) break;
        if (nl === -1) { i = s.length + 1; break; }
      }
    }
    pendingHeredocs = [];
    return i;
  };
  const addSubstitution = (inner, via) => {
    try {
      const sub = parseShell(inner, env);
      for (const c of sub.commands) nested.push({ ...c, via });
    } catch {
      nested.push({ tokens: [], redirects: [], via, unparsed: inner });
    }
  };

  // Read a $ expansion at i (s[i] === '$'); appends to cur. Returns next index.
  const readExpansion = (i) => {
    const n1 = s[i + 1];
    if (n1 === "(") {
      if (s[i + 2] === "(") { // arithmetic $((...))
        const cap = captureBalanced(s, i + 2);
        let end = cap.end;
        if (s[end] === ")") end++;
        cur.dynamic = true;
        cur.value += " ";
        return end;
      }
      const cap = captureBalanced(s, i + 1);
      addSubstitution(cap.inner, "command-substitution");
      cur.dynamic = true;
      cur.subs.push(cap.inner);
      cur.value += " ";
      return cap.end;
    }
    if (n1 === "{") {
      let depth = 0; let j = i + 1;
      while (j < s.length) {
        if (s[j] === "{") depth++;
        else if (s[j] === "}") { depth--; if (depth === 0) break; }
        j++;
      }
      if (j >= s.length) throw new ShellParseError("unterminated ${...}");
      const body = s.slice(i + 2, j);
      if (body === "HOME" && env.HOME) cur.value += env.HOME;
      else { cur.dynamic = true; cur.value += "$" + "{" + body + "}"; }
      return j + 1;
    }
    if (n1 === "'") { // ANSI-C quoting $'...'
      let j = i + 2; let raw = "";
      while (j < s.length && s[j] !== "'") {
        if (s[j] === "\\" && j + 1 < s.length) { raw += s[j] + s[j + 1]; j += 2; }
        else raw += s[j++];
      }
      if (j >= s.length) throw new ShellParseError("unterminated $'...'");
      cur.value += decodeAnsiC(raw);
      return j + 1;
    }
    if (n1 === '"') { // $"..." locale string: consume like double quotes
      let j = i + 2;
      while (j < s.length && s[j] !== '"') {
        if (s[j] === "\\" && j + 1 < s.length) { cur.value += s[j + 1]; j += 2; }
        else if (s[j] === "$") j = readExpansion(j);
        else cur.value += s[j++];
      }
      if (j >= s.length) throw new ShellParseError('unterminated $"..."');
      return j + 1;
    }
    const m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(s.slice(i + 1));
    if (m) {
      if (m[0] === "HOME" && env.HOME) cur.value += env.HOME;
      else { cur.dynamic = true; cur.value += "$" + m[0]; }
      return i + 1 + m[0].length;
    }
    if (n1 && /[@*#?$!0-9-]/.test(n1)) {
      cur.dynamic = true; cur.value += "$" + n1;
      return i + 2;
    }
    cur.value += "$";
    return i + 1;
  };

  let i = 0;
  while (i < s.length) {
    const c = s[i];
    const atTokenStart = !cur || !cur.started;

    if (c === "\\") {
      if (s[i + 1] === "\n") { i += 2; continue; } // line continuation
      startToken();
      if (s[i + 1] !== undefined) { cur.value += s[i + 1]; cur.started = true; i += 2; }
      else i++;
      continue;
    }
    if (c === "'") {
      startToken();
      const j = s.indexOf("'", i + 1);
      if (j === -1) throw new ShellParseError("unterminated single quote");
      cur.value += s.slice(i + 1, j);
      cur.started = true;
      i = j + 1;
      continue;
    }
    if (c === '"') {
      startToken(); cur.started = true;
      i++;
      while (i < s.length && s[i] !== '"') {
        const d = s[i];
        if (d === "\\" && i + 1 < s.length && ['"', "$", "`", "\\", "\n"].includes(s[i + 1])) {
          if (s[i + 1] !== "\n") cur.value += s[i + 1];
          i += 2;
        } else if (d === "$") i = readExpansion(i);
        else if (d === "`") {
          const cap = captureBacktick(s, i);
          addSubstitution(cap.inner, "command-substitution");
          cur.dynamic = true; cur.subs.push(cap.inner); cur.value += " ";
          i = cap.end;
        } else { cur.value += d; i++; }
      }
      if (i >= s.length) throw new ShellParseError("unterminated double quote");
      i++;
      continue;
    }
    if (c === "`") {
      startToken(); cur.started = true;
      const cap = captureBacktick(s, i);
      addSubstitution(cap.inner, "command-substitution");
      cur.dynamic = true; cur.subs.push(cap.inner); cur.value += " ";
      i = cap.end;
      continue;
    }
    if (c === "$") {
      startToken(); cur.started = true;
      i = readExpansion(i);
      continue;
    }
    if (c === " " || c === "\t" || c === "\r") { endToken(); i++; continue; }
    if (c === "\n") {
      flushCommand();
      i++;
      if (pendingHeredocs.length) i = consumeHeredocs(i);
      continue;
    }
    if (c === "#" && atTokenStart) {
      while (i < s.length && s[i] !== "\n") i++;
      continue;
    }
    if (c === ";" ) { endToken(); flushCommand(); i++; continue; }
    if (c === "&" && s[i + 1] === ">") {
      // &> or &>>
      endToken();
      let op = "&>"; i += 2;
      if (s[i] === ">") { op = "&>>"; i++; }
      expectingRedirect = op;
      continue;
    }
    if (c === "&") { endToken(); flushCommand(); i += s[i + 1] === "&" ? 2 : 1; continue; }
    if (c === "|") { endToken(); flushCommand(); i += (s[i + 1] === "|" || s[i + 1] === "&") ? 2 : 1; continue; }
    if (c === "(") {
      endToken(); flushCommand();
      const cap = captureBalanced(s, i);
      addSubstitution(cap.inner, "subshell");
      i = cap.end;
      continue;
    }
    if (c === ")") { endToken(); flushCommand(); i++; continue; }
    if (c === "<" || c === ">") {
      // process substitution <(...) or >(...)
      if (s[i + 1] === "(") {
        startToken(); cur.started = true;
        const cap = captureBalanced(s, i + 1);
        addSubstitution(cap.inner, "process-substitution");
        cur.dynamic = true; cur.subs.push(cap.inner); cur.value += " ";
        i = cap.end;
        continue;
      }
      // fd prefix: digits immediately before the operator belong to it
      if (cur && cur.started && /^[0-9]+$/.test(cur.value) && !cur.dynamic && cur.subs.length === 0) {
        cur = null;
      } else endToken();
      let op = c; i++;
      if (c === "<" && s[i] === "<") { op = "<<"; i++; if (s[i] === "<") { op = "<<<"; i++; } else if (s[i] === "-") { op = "<<-"; i++; } }
      else if (c === ">" && s[i] === ">") { op = ">>"; i++; }
      else if (s[i] === "&") { op = c + "&"; i++; }
      expectingRedirect = op;
      continue;
    }
    // ordinary character
    startToken();
    if (i === 0 || (cur.value === "" && !cur.started)) {
      // first char of token
    }
    if (!cur.started && c === "~") cur.tilde = true;
    if (!cur.started && (c === "*" || c === "?" || c === "[")) cur.dynamic = true;
    else if (c === "*" || c === "?" || c === "[") cur.dynamic = true;
    cur.value += c;
    cur.started = true;
    i++;
  }
  flushCommand();
  return { commands: [...commands, ...nested] };
}

const ASSIGNMENT_RE = /^([A-Za-z_][A-Za-z0-9_]*)=/;

export function isAssignmentToken(tok) {
  const m = ASSIGNMENT_RE.exec(tokenText(tok));
  return m ? { name: m[1], valueText: tokenText(tok).slice(m[0].length) } : null;
}

// Strip leading shell keywords and {} grouping tokens.
export function stripKeywords(tokens) {
  let i = 0;
  while (i < tokens.length) {
    const v = tokenText(tokens[i]);
    if (KEYWORDS.has(v)) { i++; continue; }
    break;
  }
  return tokens.slice(i);
}

const VALUE_FLAGS = {
  sudo: new Set(["-u", "-g", "-h", "-p", "-C", "-T", "-U"]),
  timeout: new Set(["-k", "-s", "--kill-after", "--signal"]),
  stdbuf: new Set(["-i", "-o", "-e", "--input", "--output", "--error"]),
  ionice: new Set(["-c", "-n", "-p", "-u"]),
  xargs: new Set(["-a", "-E", "-I", "-L", "-n", "-P", "-s", "-d", "--arg-file", "--delimiter", "--eof", "--max-args", "--max-lines", "--max-procs", "--max-chars", "--replace", "--input"]),
  env: new Set(["-u", "-C", "--unset", "--chdir"]),
};

// Remove one leading wrapper from tokens. Returns
// {tokens, via, envAssigns, spoofedName?} or null when argv0 is no wrapper.
export function unwrapOnce(tokens) {
  if (!tokens.length) return null;
  const base = basenameOf(tokenText(tokens[0]));
  const val = (idx) => (idx < tokens.length ? tokenText(tokens[idx]) : null);
  const envAssigns = [];
  let i = 1;
  const skipFlags = (opts) => {
    while (i < tokens.length) {
      const t = tokenText(tokens[i]);
      if (t === "--") { i++; break; }
      if (!t.startsWith("-") || t === "-") break;
      const eq = t.indexOf("=");
      const name = eq === -1 ? t : t.slice(0, eq);
      if (opts.valueFlags.has(name) && eq === -1) { i += 2; continue; }
      if (opts.lastCharValue && t.length >= 2 && !t.startsWith("--")) {
        const last = t[t.length - 1];
        if (opts.lastCharValue.includes(last) && t.length === 2) { i += 2; continue; }
      }
      if (opts.stopAtAssignment && ASSIGNMENT_RE.test(t)) break;
      i++;
    }
  };

  switch (base) {
    case "command": {
      // command [-p|-v|-V] [--] cmd...
      skipFlags({ valueFlags: new Set() });
      if (i >= tokens.length) return null;
      return { tokens: tokens.slice(i), via: "command", envAssigns };
    }
    case "exec": {
      let spoofedName;
      while (i < tokens.length) {
        const t = tokenText(tokens[i]);
        if (t === "--") { i++; break; }
        if (t === "-a") { spoofedName = val(i + 1) ?? undefined; i += 2; continue; }
        if (t.startsWith("-a") && t.length > 2) { spoofedName = t.slice(2); i++; continue; }
        if (t.startsWith("-")) { i++; continue; }
        break;
      }
      if (i >= tokens.length) return null;
      return { tokens: tokens.slice(i), via: "exec", envAssigns, spoofedName };
    }
    case "env": {
      while (i < tokens.length) {
        const t = tokenText(tokens[i]);
        if (t === "--") { i++; break; }
        if (t === "-S" || t === "--split-string") return null; // handled as opaque payload by caller
        const a = isAssignmentToken(tokens[i]);
        if (a) { envAssigns.push({ name: a.name, token: tokens[i] }); i++; continue; }
        if (t.startsWith("-")) {
          const eq = t.indexOf("=");
          const name = eq === -1 ? t : t.slice(0, eq);
          if (VALUE_FLAGS.env.has(name) && eq === -1) i += 2; else i++;
          continue;
        }
        break;
      }
      if (i >= tokens.length) return null;
      return { tokens: tokens.slice(i), via: "env", envAssigns };
    }
    case "sudo": {
      skipFlags({ valueFlags: VALUE_FLAGS.sudo, lastCharValue: "ughpCT", stopAtAssignment: true });
      while (i < tokens.length && isAssignmentToken(tokens[i])) {
        const a = isAssignmentToken(tokens[i]);
        envAssigns.push({ name: a.name, token: tokens[i] });
        i++;
      }
      if (i >= tokens.length) return null;
      return { tokens: tokens.slice(i), via: "sudo", envAssigns };
    }
    case "nice": {
      skipFlags({ valueFlags: new Set(["-n", "--adjustment"]) });
      if (i >= tokens.length) return null;
      return { tokens: tokens.slice(i), via: "nice", envAssigns };
    }
    case "nohup":
      return tokens.length > 1 ? { tokens: tokens.slice(1), via: "nohup", envAssigns } : null;
    case "timeout": {
      skipFlags({ valueFlags: VALUE_FLAGS.timeout });
      i++; // duration
      if (i >= tokens.length) return null;
      return { tokens: tokens.slice(Math.min(i, tokens.length)), via: "timeout", envAssigns };
    }
    case "stdbuf": {
      skipFlags({ valueFlags: VALUE_FLAGS.stdbuf });
      if (i >= tokens.length) return null;
      return { tokens: tokens.slice(i), via: "stdbuf", envAssigns };
    }
    case "ionice": {
      skipFlags({ valueFlags: VALUE_FLAGS.ionice });
      if (i >= tokens.length) return null;
      return { tokens: tokens.slice(i), via: "ionice", envAssigns };
    }
    case "setsid": {
      skipFlags({ valueFlags: new Set(["--ctty"]) });
      if (i >= tokens.length) return null;
      return { tokens: tokens.slice(i), via: "setsid", envAssigns };
    }
    case "time": {
      skipFlags({ valueFlags: new Set() });
      if (i >= tokens.length) return null;
      return { tokens: tokens.slice(i), via: "time", envAssigns };
    }
    case "xargs": {
      skipFlags({ valueFlags: VALUE_FLAGS.xargs });
      if (i >= tokens.length) return null;
      return { tokens: tokens.slice(i), via: "xargs", envAssigns };
    }
    case "busybox": {
      // busybox <applet> ... — the applet name becomes the effective argv0
      if (tokens.length < 2) return null;
      return { tokens: tokens.slice(1), via: "busybox", envAssigns };
    }
    case "rtk": {
      // RTK (token-saving command proxy) rewrites e.g. `git status` to
      // `rtk git status`; its OpenCode plugin does this in the same
      // tool.execute.before hook we enforce in, so when RTK loads first we
      // would otherwise see argv0="rtk" and miss the wrapped command.
      // Skip RTK global flags and an optional `proxy` passthrough token.
      skipFlags({ valueFlags: new Set() });
      if (i < tokens.length && tokenText(tokens[i]) === "proxy") i++;
      if (i >= tokens.length) return null;
      return { tokens: tokens.slice(i), via: "rtk", envAssigns };
    }
    default:
      return null;
  }
}

// Resolve one simple command: strip keywords, collect assignment prefixes,
// unwrap wrapper chain. Returns {argv, envAssigns, wrappers, spoofedName}.
export function resolveSimpleCommand(rawTokens) {
  let tokens = stripKeywords(rawTokens);
  const envAssigns = [];
  while (tokens.length) {
    const a = isAssignmentToken(tokens[0]);
    if (!a) break;
    envAssigns.push({ name: a.name, token: tokens[0] });
    tokens = tokens.slice(1);
  }
  const wrappers = [];
  let spoofedName;
  for (let depth = 0; depth < 8 && tokens.length; depth++) {
    const un = unwrapOnce(tokens);
    if (!un) break;
    wrappers.push(un.via);
    envAssigns.push(...un.envAssigns);
    if (un.spoofedName !== undefined) spoofedName = un.spoofedName;
    tokens = un.tokens;
    // assignments may follow a wrapper (e.g. env handled internally; sudo VAR=..)
    while (tokens.length && isAssignmentToken(tokens[0])) {
      const a = isAssignmentToken(tokens[0]);
      envAssigns.push({ name: a.name, token: tokens[0] });
      tokens = tokens.slice(1);
    }
  }
  return { argv: tokens.length ? tokens : null, envAssigns, wrappers, spoofedName };
}

export function isNoExecBuiltin(argv) {
  if (!argv?.length) return true;
  const base = basenameOf(tokenText(argv[0]));
  return BUILTINS_NOEXEC.has(base) && !tokenText(argv[0]).includes("/");
}

const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "ash", "csh", "tcsh", "fish"]);
const INTERPRETERS = /^(python|node|perl|ruby|php|lua|tclsh|groovy|deno|bun)(\d+(\.\d+)?)?$/;

// Classify execution-through-another-program forms. Returns null or
// {kind: 'shell-c'|'eval'|'interpreter'|'env-split'|'ssh'|'source', payloadTokens, base}.
export function classifyExec(argv) {
  if (!argv?.length) return null;
  const base = basenameOf(tokenText(argv[0]));
  const args = argv.slice(1);
  const findFlagPayload = (isFlag) => {
    for (let k = 0; k < args.length; k++) {
      const t = tokenText(args[k]);
      if (t === "--") return null;
      const r = isFlag(t, args[k], k);
      if (r) return r;
    }
    return null;
  };
  if (SHELLS.has(base)) {
    const hit = findFlagPayload((t) => {
      if (/^-[A-Za-z]*c$/.test(t) || /^-[A-Za-z]*c.+/.test(t)) {
        if (t.length > 2 && /^-[A-Za-z]*c/.test(t) && t.indexOf("c") < t.length - 1 && !/^-[A-Za-z]*c$/.test(t)) {
          // -cPAYLOAD attached form
          const ci = t.indexOf("c");
          return { payloadTokens: [{ value: t.slice(ci + 1), dynamic: false, subs: [] }], attached: true };
        }
        return "next";
      }
      return null;
    });
    if (hit === "next") {
      const idx = args.findIndex((a) => /^-[A-Za-z]*c$/.test(tokenText(a)));
      if (idx + 1 < args.length) return { kind: "shell-c", payloadTokens: [args[idx + 1]], base };
      return { kind: "shell-c", payloadTokens: [], base };
    }
    if (hit) return { kind: "shell-c", payloadTokens: hit.payloadTokens, base };
    return null;
  }
  if (base === "eval") return { kind: "eval", payloadTokens: args, base };
  if (base === "source" || base === ".") return { kind: "source", payloadTokens: args, base };
  if (base === "env") {
    for (let k = 0; k < args.length; k++) {
      if (tokenText(args[k]) === "-S" && k + 1 < args.length)
        return { kind: "env-split", payloadTokens: [args[k + 1]], base };
    }
    return null;
  }
  if ((base === "docker" || base === "podman") && tokenText(argv[1]) === "exec") {
    // docker exec [flags] <container> <command...>
    const rest = argv.slice(2);
    const valueFlags = new Set(["-u", "--user", "-w", "--workdir", "-e", "--env"]);
    let k = 0;
    while (k < rest.length) {
      const t = tokenText(rest[k]);
      if (t === "--") { k++; break; }
      if (t.startsWith("-")) { k += valueFlags.has(t) && t.length <= 3 ? 2 : 1; continue; }
      break;
    }
    k++; // container name
    if (k < rest.length) return { kind: "container-exec", payloadTokens: rest.slice(k), base };
    return null;
  }
  if (base === "kubectl" && tokenText(argv[1]) === "exec") {
    // kubectl exec <pod> [--] <command...>
    const rest = argv.slice(2);
    const dd = rest.findIndex((t) => tokenText(t) === "--");
    if (dd !== -1 && dd + 1 < rest.length) return { kind: "container-exec", payloadTokens: rest.slice(dd + 1), base };
    const valueFlags = new Set(["-n", "--namespace", "-c", "--container", "-u", "--user"]);
    let k = 0;
    while (k < rest.length) {
      const t = tokenText(rest[k]);
      if (t.startsWith("-")) { k += valueFlags.has(t) ? 2 : 1; continue; }
      break;
    }
    k++; // pod name
    if (k < rest.length) return { kind: "container-exec", payloadTokens: rest.slice(k), base };
    return null;
  }
  if (base === "ssh") {
    // ssh [flags] host [command...]: payload is everything after the host
    // token (first non-flag token that is not a flag value). Approximate:
    // find first token not starting with '-' after skipping flag values.
    let k = 0;
    const valueFlags = new Set(["-p", "-i", "-o", "-F", "-J", "-W", "-l", "-L", "-R", "-D", "-b", "-c", "-m", "-S", "-w"]);
    while (k < args.length) {
      const t = tokenText(args[k]);
      if (t === "--") { k++; break; }
      if (t.startsWith("-")) {
        if (valueFlags.has(t) && t.length === 2) k += 2; else k++;
        continue;
      }
      break;
    }
    k++; // host
    if (k < args.length) return { kind: "ssh", payloadTokens: args.slice(k), base };
    return null;
  }
  if (INTERPRETERS.test(base)) {
    const hit = findFlagPayload((t) => {
      if (t === "-c" || t === "-e" || t === "--eval" || t === "--execute") return "next";
      if (/^-[A-Za-z]*e$/.test(t) && base.startsWith("node")) return "next";
      return null;
    });
    if (hit === "next") {
      const idx = args.findIndex((a) => ["-c", "-e", "--eval", "--execute"].includes(tokenText(a)) || (base.startsWith("node") && /^-[A-Za-z]*e$/.test(tokenText(a))));
      if (idx + 1 < args.length) return { kind: "interpreter", payloadTokens: [args[idx + 1]], base };
      return { kind: "interpreter", payloadTokens: [], base };
    }
    return null;
  }
  return null;
}
