// Guard compilation and evaluation.
//
// A guard is compiled from an OpenCode-style shell permission glob such as
// "mycommand * --parameter=value1". The glob becomes ordered token segments
// (literal tokens and bare `*` spans). Evaluation is stricter than glob
// matching: required `--flag=value` parameters must be present with exactly
// that value, in any other form or with any other value they conflict;
// duplicates and GNU-style abbreviated long flags are denied; dynamic
// (unverifiable) arguments to a guarded command are denied.

import { createHash } from "node:crypto";
import { accessSync, constants, readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  basenameOf,
  classifyExec,
  expandHomePrefix,
  isNoExecBuiltin,
  normalizeCommandPath,
  parseShell,
  resolveSimpleCommand,
  tokenText,
} from "./shell.js";

export const DANGEROUS_ENV = new Set([
  "PATH", "PYTHONPATH", "PYTHONHOME", "NODE_OPTIONS", "NODE_PATH",
  "PERL5LIB", "PERLLIB", "RUBYLIB", "RUBYOPT", "BASH_ENV", "ENV",
  "ZDOTDIR", "IFS", "CDPATH", "PROMPT_COMMAND", "PS1", "PS4",
  "CLASSPATH", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
]);
const DANGEROUS_ENV_PREFIXES = ["LD_", "DYLD_"];

export function isDangerousEnvName(name) {
  if (DANGEROUS_ENV.has(name)) return true;
  return DANGEROUS_ENV_PREFIXES.some((p) => name.startsWith(p));
}

export class GuardCompileError extends Error {}

// Split a pattern string into tokens, honoring single/double quotes and
// backslash escapes. Each token reports whether any part was quoted (a
// quoted `*` is a literal asterisk, not a wildcard).
export function tokenizePattern(pattern) {
  const s = String(pattern);
  const tokens = [];
  let cur = null;
  const start = () => { if (!cur) cur = { text: "", quoted: false }; };
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === " " || c === "\t" || c === "\n" || c === "\r") {
      if (cur) { tokens.push(cur); cur = null; }
      i++; continue;
    }
    if (c === "\\" && i + 1 < s.length) { start(); cur.text += s[++i]; cur.quoted = true; i++; continue; }
    if (c === "'") {
      start(); cur.quoted = true;
      const j = s.indexOf("'", i + 1);
      if (j === -1) throw new GuardCompileError(`unterminated single quote in pattern: ${pattern}`);
      cur.text += s.slice(i + 1, j);
      i = j + 1; continue;
    }
    if (c === '"') {
      start(); cur.quoted = true;
      i++;
      while (i < s.length && s[i] !== '"') {
        if (s[i] === "\\" && i + 1 < s.length) cur.text += s[++i];
        else cur.text += s[i];
        i++;
      }
      if (i >= s.length) throw new GuardCompileError(`unterminated double quote in pattern: ${pattern}`);
      i++; continue;
    }
    start(); cur.text += c; i++;
  }
  if (cur) tokens.push(cur);
  return tokens;
}

export function hasGlobChars(text) {
  return text.includes("*") || text.includes("?");
}

// Within-token glob match: `*` any run, `?` one char, everything else literal.
export function globTokenMatch(patternText, value) {
  let re = "^";
  for (const ch of patternText) {
    if (ch === "*") re += "[\\s\\S]*";
    else if (ch === "?") re += "[\\s\\S]";
    else re += ch.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  re += "$";
  return new RegExp(re).test(value);
}

function segmentFromPatternToken(tok) {
  if (!tok.quoted && tok.text === "*") return { type: "any" };
  return { type: "token", raw: tok.text, glob: !tok.quoted && hasGlobChars(tok.text) };
}

const LONG_FLAG_RE = /^--([A-Za-z0-9][A-Za-z0-9_-]*)/;

// Derive required long flags from segments. Mirrors the token forms:
/// --flag=value  -> {form:"eq"}    --flag value -> {form:"split"}
//  --flag=*      -> {form:"eq-glob"}  --flag alone -> {form:"flag"}
export function deriveRequiredFlags(segments) {
  const flags = [];
  const byName = new Map();
  const add = (f) => {
    const prev = byName.get(f.name);
    if (prev) {
      const same = prev.form === f.form && prev.value === f.value && prev.valuePattern === f.valuePattern;
      if (!same) {
        throw new GuardCompileError(
          `conflicting required values for --${f.name} in one guard pattern`,
        );
      }
      return;
    }
    byName.set(f.name, f);
    flags.push(f);
  };
  for (let idx = 0; idx < segments.length; idx++) {
    const seg = segments[idx];
    if (seg.type !== "token") continue;
    const raw = seg.raw;
    const m = LONG_FLAG_RE.exec(raw);
    if (!m) continue;
    const name = m[1];
    const rest = raw.slice(2 + name.length);
    if (rest.startsWith("=")) {
      const value = rest.slice(1);
      if (seg.glob) add({ name, form: "eq-glob", valuePattern: value, repeatable: false });
      else add({ name, form: "eq", value, repeatable: false });
    } else if (rest === "") {
      const next = segments[idx + 1];
      if (next?.type === "token" && !next.glob && !next.raw.startsWith("-") && next.raw !== "") {
        add({ name, form: "split", value: next.raw, repeatable: false });
      } else {
        add({ name, form: "flag", repeatable: false });
      }
    }
    // other forms (--flagSuffix...) are ordinary literal tokens, not flags
  }
  return flags;
}

// Build a guard from token segments (used by pattern compilation, nono
// profile import, and explicit guard objects).
export function buildGuard({ command, segments, sourcePattern, source, executable, sha256, denyTokens, denyFlags, denySequences, repeatableFlags, effect = "allow" }) {
  const requiredFlags = deriveRequiredFlags(segments);
  if (repeatableFlags?.length) {
    const rep = new Set(repeatableFlags.map((f) => String(f).replace(/^--/, "").split("=")[0]));
    for (const f of requiredFlags) if (rep.has(f.name)) f.repeatable = true;
  }
  return {
    command,
    effect,
    commandBase: basenameOf(command),
    segments,
    requiredFlags,
    sourcePattern: sourcePattern ?? null,
    source: source ?? null,
    executable: executable ?? null,
    sha256: sha256 ?? null,
    denyTokens: (denyTokens ?? []).map((t) => ({ raw: String(t), glob: hasGlobChars(String(t)) })),
    denyFlags: (denyFlags ?? []).map((f) => String(f).replace(/^--/, "").split("=")[0]),
    denySequences: denySequences ?? [], // [{tokens:[...]}] contiguous, from nono deny rules
  };
}

// Compile a glob pattern string such as "mycommand * --parameter=value1".
// effect "deny" compiles a deny guard (matching invocations are blocked;
// used to translate deny permission rules and default-allow profiles).
export function compilePatternGuard(pattern, source = null, effect = "allow") {
  const toks = tokenizePattern(pattern);
  if (!toks.length) throw new GuardCompileError("empty guard pattern");
  const head = toks[0];
  if (!head.quoted && hasGlobChars(head.text)) {
    throw new GuardCompileError(
      `guard pattern must start with a literal command name, got "${head.text}" in "${pattern}"`,
    );
  }
  const segments = toks.slice(1).map(segmentFromPatternToken);
  return buildGuard({ command: head.text, segments, sourcePattern: String(pattern), source, effect });
}

function normalizeExplicitPath(p) {
  const ex = expandHomePrefix(String(p), process.env);
  return ex.value;
}

// Compile an explicit guard object:
// {pattern} | {argv:{exact|prefix|contains}}, command?, executable?, sha256?,
// denyTokens?, denyFlags?, repeatableFlags?
export function compileExplicitGuard(obj, source = null) {
  if (!obj || typeof obj !== "object") throw new GuardCompileError("guard entry must be a string or object");
  let guard;
  if (typeof obj.pattern === "string") {
    guard = compilePatternGuard(obj.pattern, source, obj.effect === "deny" ? "deny" : "allow");
    if (obj.command && basenameOf(String(obj.command)) !== guard.commandBase) {
      throw new GuardCompileError(`guard command "${obj.command}" does not match pattern head "${guard.command}"`);
    }
    if (obj.command && String(obj.command).includes("/") && !guard.command.includes("/")) {
      guard.command = String(obj.command);
      guard.commandBase = basenameOf(guard.command);
    }
  } else if (obj.argv && typeof obj.argv === "object") {
    if (!obj.command) throw new GuardCompileError("guard with argv matcher requires a command");
    guard = buildGuard({
      command: String(obj.command),
      segments: matcherToSegments(obj.argv),
      sourcePattern: null,
      source,
      effect: obj.effect === "deny" ? "deny" : "allow",
    });
  } else {
    throw new GuardCompileError("guard object requires a pattern or an argv matcher");
  }
  if (obj.executable !== undefined) {
    const exe = normalizeExplicitPath(obj.executable);
    if (!exe.startsWith("/")) {
      throw new GuardCompileError(`guard executable must be an absolute path, got "${obj.executable}"`);
    }
    guard.executable = exe;
  }
  if (obj.sha256 !== undefined) {
    if (!/^[0-9a-fA-F]{64}$/.test(String(obj.sha256))) {
      throw new GuardCompileError(`guard sha256 must be 64 hex characters, got "${obj.sha256}"`);
    }
    guard.sha256 = String(obj.sha256).toLowerCase();
  }
  guard.denyTokens = (obj.denyTokens ?? guard.denyTokens).map((t) => ({ raw: String(t), glob: hasGlobChars(String(t)) }));
  guard.denyFlags = [...(guard.denyFlags ?? []), ...(obj.denyFlags ?? []).map((f) => String(f).replace(/^--/, "").split("=")[0])];
  if (obj.repeatableFlags) {
    const rep = new Set(obj.repeatableFlags.map((f) => String(f).replace(/^--/, "").split("=")[0]));
    for (const f of guard.requiredFlags) if (rep.has(f.name)) f.repeatable = true;
  }
  return guard;
}

// nono argv matcher -> guard segments (inverse of the exporter).
export function matcherToSegments(matcher) {
  const lit = (tokens) => tokens.map((t) => ({ type: "token", raw: String(t), glob: false }));
  if (Array.isArray(matcher.exact)) return lit(matcher.exact);
  if (Array.isArray(matcher.prefix)) return [...lit(matcher.prefix), { type: "any" }];
  if (Array.isArray(matcher.contains)) {
    if (matcher.contains.length === 0) return [{ type: "any" }];
    return [{ type: "any" }, ...lit(matcher.contains)];
  }
  throw new GuardCompileError(`unsupported argv matcher: ${JSON.stringify(matcher)}`);
}

export function guardLiteralTokens(guard) {
  return guard.segments.filter((s) => s.type === "token" && !s.glob).map((s) => s.raw);
}

// Ordered matching of segments against argv tokens (values). `*` segments
// consume zero or more tokens; position matters (a trailing literal in the
// pattern must be the last token, as in the source glob).
export function matchSegments(segments, values) {
  const memo = new Map();
  const go = (si, ti) => {
    const key = si + "," + ti;
    if (memo.has(key)) return memo.get(key);
    let ok;
    if (si === segments.length) ok = ti === values.length;
    else {
      const seg = segments[si];
      if (seg.type === "any") {
        ok = go(si + 1, ti) || (ti < values.length && go(si, ti + 1));
      } else if (ti < values.length) {
        const matches = seg.glob ? globTokenMatch(seg.raw, values[ti]) : seg.raw === values[ti];
        ok = matches && go(si + 1, ti + 1);
      } else ok = false;
    }
    memo.set(key, ok);
    return ok;
  };
  return go(0, 0);
}

function checkRequiredFlags(guard, values) {
  const failures = [];
  const dashdash = values.indexOf("--");
  const flagRegion = dashdash === -1 ? values : values.slice(0, dashdash);
  for (const req of guard.requiredFlags) {
    let occurrences = 0;
    for (let i = 0; i < flagRegion.length; i++) {
      const tok = flagRegion[i];
      if (!tok.startsWith("--")) continue;
      const body = tok.slice(2);
      const eqAt = body.indexOf("=");
      const name = eqAt === -1 ? body : body.slice(0, eqAt);
      const eqValue = eqAt === -1 ? null : body.slice(eqAt + 1);
      if (name === req.name) {
        occurrences++;
        if (req.form === "eq") {
          if (eqValue === null) failures.push({ code: "wrong_flag_form", message: `--${req.name} must use --${req.name}=${req.value} form (split form found)` });
          else if (eqValue !== req.value) failures.push({ code: "conflicting_flag_value", message: `--${req.name} must equal "${req.value}", found "${eqValue}"` });
        } else if (req.form === "split") {
          if (eqValue !== null) failures.push({ code: "wrong_flag_form", message: eqValue === req.value ? `--${req.name} must use split form "--${req.name} ${req.value}"` : `--${req.name} must equal "${req.value}", found "${eqValue}"` });
          else {
            const next = flagRegion[i + 1];
            if (next !== req.value) failures.push({ code: "conflicting_flag_value", message: `--${req.name} must be followed by "${req.value}"${next !== undefined ? `, found "${next}"` : ""}` });
          }
        } else if (req.form === "flag") {
          if (eqValue !== null) failures.push({ code: "conflicting_flag_value", message: `--${req.name} is a boolean flag but was given a value "${eqValue}"` });
        } else if (req.form === "eq-glob") {
          if (eqValue === null) failures.push({ code: "wrong_flag_form", message: `--${req.name} must use --${req.name}=<value> form` });
          else if (!globTokenMatch(req.valuePattern, eqValue)) failures.push({ code: "conflicting_flag_value", message: `--${req.name} value "${eqValue}" does not match required pattern "${req.valuePattern}"` });
        }
      } else if (name.length > 0 && req.name.startsWith(name)) {
        failures.push({ code: "abbreviated_flag", message: `--${name} looks like an abbreviated form of required --${req.name}` });
      }
    }
    if (occurrences === 0) {
      failures.push({ code: "missing_required_flag", message: `required flag --${req.name}${req.form === "eq" ? `=${req.value}` : req.form === "split" ? ` ${req.value}` : ""} is missing` });
    } else if (occurrences > 1 && !req.repeatable) {
      failures.push({ code: "duplicate_flag", message: `--${req.name} must appear exactly once, found ${occurrences}` });
    }
  }
  return failures;
}

function checkDenyRules(guard, values) {
  const failures = [];
  for (const t of guard.denyTokens) {
    if (values.some((v) => (t.glob ? globTokenMatch(t.raw, v) : v === t.raw))) {
      failures.push({ code: "denied_token", message: `token "${t.raw}" is forbidden for ${guard.command}` });
    }
  }
  for (const name of guard.denyFlags) {
    if (values.some((v) => {
      if (!v.startsWith("--")) return false;
      const body = v.slice(2);
      return (body.split("=")[0]) === name;
    })) failures.push({ code: "denied_flag", message: `flag --${name} is forbidden for ${guard.command}` });
  }
  for (const seq of guard.denySequences ?? []) {
    const toks = seq.tokens ?? [];
    if (!toks.length) continue;
    outer: for (let i = 0; i + toks.length <= values.length; i++) {
      for (let j = 0; j < toks.length; j++) if (values[i + j] !== toks[j]) continue outer;
      failures.push({ code: "denied_sequence", message: `argument sequence "${toks.join(" ")}" is forbidden for ${guard.command}` });
      break;
    }
  }
  return failures;
}

export function resolveExecutablePath(argv0, cwd, env = process.env) {
  const v = normalizeCommandPath(argv0, env);
  if (v.includes("/")) {
    const candidate = resolve(cwd, v);
    try { return { path: realpathSync(candidate), exists: true }; }
    catch { return { path: candidate, exists: false }; }
  }
  const pathEnv = env.PATH ?? "";
  for (const entry of pathEnv.split(":")) {
    const dir = entry === "" ? cwd : resolve(cwd, entry.replace(/^~\//, (env.HOME ?? "~") + "/"));
    const candidate = join(dir, v);
    try {
      accessSync(candidate, constants.X_OK);
      try { return { path: realpathSync(candidate), exists: true }; }
      catch { return { path: candidate, exists: true }; }
    } catch { /* keep searching */ }
  }
  return { path: null, exists: false };
}

function argvTokensHasDynamic(argvTokens) {
  return argvTokens.some((t) => typeof t === "object" && t.dynamic);
}

function evaluateAgainstGuard(guard, argvTokens, ctx) {
  const failures = [];
  const values = argvTokens.map(tokenText);
  const args = values.slice(1);

  if (argvTokens.some((t) => typeof t === "object" && t.dynamic)) {
    failures.push({ code: "dynamic_argument", message: `guarded command ${guard.command} has an argument whose value cannot be verified statically (expansion, substitution, or glob)` });
  }
  for (const ea of ctx.envAssigns) {
    if (isDangerousEnvName(ea.name)) {
      failures.push({ code: "dangerous_env", message: `environment assignment ${ea.name}=... would alter how ${guard.command} executes` });
    }
  }
  if (ctx.spoofedName && basenameOf(ctx.spoofedName) !== basenameOf(values[0])) {
    failures.push({ code: "argv0_spoof", message: `exec -a spoofs argv0 as "${ctx.spoofedName}" for a different binary` });
  }
  if (guard.executable) {
    const resolved = ctx.resolveExecutable(values[0]);
    if (!resolved.exists) failures.push({ code: "executable_not_found", message: `pinned executable ${guard.executable} could not be resolved for "${values[0]}"` });
    else if (resolved.path !== guard.executable) {
      let pinnedReal = guard.executable;
      try { pinnedReal = realpathSync(guard.executable); } catch { /* keep literal */ }
      if (resolved.path !== pinnedReal) failures.push({ code: "executable_mismatch", message: `"${values[0]}" resolves to ${resolved.path}, guard pins ${guard.executable}` });
    }
    if (guard.sha256 && resolved.exists) {
      try {
        const digest = createHash("sha256").update(readFileSync(resolved.path)).digest("hex");
        if (digest !== guard.sha256) failures.push({ code: "executable_sha256_mismatch", message: `${resolved.path} sha256 ${digest} does not match pinned ${guard.sha256}` });
      } catch (e) {
        failures.push({ code: "executable_sha256_mismatch", message: `could not hash ${resolved.path}: ${e.message}` });
      }
    }
  }
  if (!matchSegments(guard.segments, args)) {
    failures.push({ code: "pattern_mismatch", message: `arguments do not match guard pattern "${guard.sourcePattern ?? guard.command}" (got: ${values.join(" ")})` });
  }
  failures.push(...checkRequiredFlags(guard, args));
  failures.push(...checkDenyRules(guard, args));
  return failures;
}

export function guardsByBase(guards) {
  const map = new Map();
  for (const g of guards) {
    const list = map.get(g.commandBase) ?? [];
    list.push(g);
    map.set(g.commandBase, list);
  }
  return map;
}

function containsGuardedWord(text, byBase) {
  const lower = ` ${String(text).toLowerCase()} `;
  for (const base of byBase.keys()) {
    if (lower.includes(base.toLowerCase())) return base;
  }
  return null;
}

function joinTokenValues(tokens) {
  return tokens.map(tokenText).join(" ");
}

function evaluateSimpleCommand(cmd, env, rawHint, depth) {
  // cmd: {tokens, redirects, via, unparsed?}
  if (cmd.unparsed !== undefined) {
    return {
      status: "denied",
      reasons: [{ code: "unparseable_substitution", message: `could not parse substitution: ${String(cmd.unparsed).slice(0, 120)}` }],
      argv: [],
    };
  }
  const { argv, envAssigns, wrappers, spoofedName } = resolveSimpleCommand(cmd.tokens);
  if (!argv) {
    return { status: "unguarded", reasons: [], argv: [], wrappers };
  }
  const values = argv.map(tokenText);
  const interpNote = wrappers.length ? ` (via ${wrappers.join(" -> ")})` : "";

  const cls = classifyExec(argv);
  if (cls) {
    const verdict = evaluateExecForm(cls, argv, env, rawHint, depth);
    if (verdict) return { ...verdict, argv: values, wrappers };
  }

  if (isNoExecBuiltin(argv)) {
    return { status: "unguarded", reasons: [], argv: values, wrappers };
  }

  const argv0Tok = argv[0];
  const base = basenameOf(normalizeCommandPath(tokenText(argv0Tok), env));
  const byBase = env.__byBase;
  const allCandidates = byBase.get(base) ?? [];
  const candidates = allCandidates.filter((g) => g.effect !== "deny");
  const denyGuards = allCandidates.filter((g) => g.effect === "deny");
  const argv0Dynamic = typeof argv0Tok === "object" && argv0Tok.dynamic;

  // Deny guards win first (mirrors nono's deny -> allow evaluation order).
  // A deny guard applies only on a confident static match: no dynamic
  // tokens, and the literal segment sequence matches.
  if (denyGuards.length && !argv0Dynamic && !argvTokensHasDynamic(argv)) {
    for (const dg of denyGuards) {
      if (matchSegments(dg.segments, values.slice(1))) {
        return {
          status: "denied",
          reasons: [{ code: "denied_by_guard", message: `matches deny guard "${dg.sourcePattern ?? dg.command}"${interpNote}` }],
          argv: values, wrappers, guard: dg,
        };
      }
    }
  }

  if (!candidates.length) {
    if (argv0Dynamic && containsGuardedWord(rawHint, byBase)) {
      return {
        status: "denied",
        reasons: [{ code: "unverifiable_argv0", message: `command name is dynamic and the invocation mentions guarded command "${containsGuardedWord(rawHint, byBase)}"; refusing unverifiable execution` }],
        argv: values, wrappers,
      };
    }
    if (env.opts.unmatched === "deny") {
      return {
        status: "denied",
        reasons: [{ code: "no_matching_guard", message: `no guard allows "${values[0]}" (unmatched: deny)` }],
        argv: values, wrappers,
      };
    }
    return { status: "unguarded", reasons: [], argv: values, wrappers };
  }

  if (argv0Dynamic) {
    return {
      status: "denied",
      reasons: [{ code: "unverifiable_argv0", message: `guarded command name "${values[0]}" is dynamic and cannot be verified` }],
      argv: values, wrappers, guard: candidates[0],
    };
  }

  const ctx = {
    envAssigns,
    spoofedName,
    resolveExecutable: (a0) => resolveExecutablePath(a0, env.opts.cwd ?? process.cwd(), env.processEnv),
  };
  let best = null;
  for (const guard of candidates) {
    const failures = evaluateAgainstGuard(guard, argv, ctx);
    if (failures.length === 0) {
      return {
        status: "allowed",
        reasons: [{ code: "guard_match", message: `matches guard "${guard.sourcePattern ?? guard.command}"${interpNote}` }],
        argv: values, wrappers, guard,
      };
    }
    if (!best || failures.length < best.failures.length) best = { guard, failures };
  }
  return {
    status: "denied",
    reasons: best.failures.map((f) => ({ ...f, message: f.message + interpNote })),
    argv: values, wrappers, guard: best.guard,
  };
}

function evaluateExecForm(cls, argv, env, rawHint, depth) {
  const byBase = env.__byBase;
  const payloadDynamic = cls.payloadTokens.some((t) => typeof t === "object" && t.dynamic);
  const payloadText = joinTokenValues(cls.payloadTokens);

  if (cls.kind === "shell-c" || cls.kind === "eval" || cls.kind === "env-split") {
    if (!cls.payloadTokens.length) {
      return { status: "denied", reasons: [{ code: "opaque_payload", message: `${cls.base} execution form has no verifiable payload` }] };
    }
    if (payloadDynamic) {
      return { status: "denied", reasons: [{ code: "opaque_dynamic_payload", message: `${cls.base} payload is dynamic and cannot be verified` }] };
    }
    const script = cls.kind === "eval" ? payloadText : String(cls.payloadTokens[0].value);
    const inner = evaluateCommandString(script, env.__guards, { ...env.opts, env: env.processEnv, __depth: depth + 1, __byBase: byBase });
    const innerStatus = inner.status === "denied" ? "denied" : inner.status === "allowed" ? "allowed" : "unguarded";
    return {
      status: innerStatus,
      reasons: inner.reasons.map((r) => ({ ...r, message: `${cls.base} payload: ${r.message}` })),
      subcommands: inner.subcommands,
    };
  }
  if (cls.kind === "ssh" || cls.kind === "container-exec") {
    const label = cls.kind === "ssh" ? "ssh" : `${cls.base} exec`;
    if (payloadDynamic) {
      if (containsGuardedWord(payloadText + " " + rawHint, byBase)) {
        return { status: "denied", reasons: [{ code: "opaque_dynamic_payload", message: `${label} command payload is dynamic and mentions a guarded command` }] };
      }
      return null; // unguarded: the remote command is governed by OpenCode permissions
    }
    const inner = evaluateCommandString(payloadText, env.__guards, { ...env.opts, env: env.processEnv, __depth: depth + 1, __byBase: byBase });
    if (inner.status === "unguarded") return null;
    return {
      status: inner.status,
      reasons: inner.reasons.map((r) => ({ ...r, message: `${label} payload: ${r.message}` })),
      subcommands: inner.subcommands,
    };
  }
  if (cls.kind === "interpreter") {
    if (containsGuardedWord(payloadText, byBase)) {
      return { status: "denied", reasons: [{ code: "opaque_code_payload", message: `guarded command is hidden inside a ${cls.base} code payload; refusing unverifiable execution` }] };
    }
    return null;
  }
  if (cls.kind === "source") {
    const args = cls.payloadTokens;
    if (args.some((t) => typeof t === "object" && t.dynamic) || containsGuardedWord(payloadText, byBase)) {
      // Try to verify a literal file's contents; otherwise fail closed.
      const fileTok = args.find((t) => !(typeof t === "object" && t.dynamic));
      if (fileTok) {
        try {
          const path = resolve(env.opts.cwd ?? process.cwd(), normalizeCommandPath(tokenText(fileTok), env.processEnv));
          const content = readFileSync(path, "utf8");
          const inner = evaluateCommandString(content, env.__guards, { ...env.opts, env: env.processEnv, __depth: depth + 1, __byBase: byBase });
          if (inner.status !== "unguarded") {
            return { status: inner.status, reasons: inner.reasons.map((r) => ({ ...r, message: `sourced file: ${r.message}` })), subcommands: inner.subcommands };
          }
          return null;
        } catch { /* fall through to deny */ }
      }
      return { status: "denied", reasons: [{ code: "opaque_source", message: "sourcing a dynamic or guarded-command-mentioning file cannot be verified" }] };
    }
    return null;
  }
  return null;
}

// Evaluate a whole shell command string against the guards.
// opts: {unmatched?: 'allow'|'deny', cwd?: string, env?: object}
// Returns {status:'allowed'|'denied'|'unguarded', reasons, subcommands}
export function evaluateCommandString(input, guards, opts = {}) {
  const processEnv = opts.env ?? process.env;
  const byBase = opts.__byBase ?? guardsByBase(guards);
  const depth = opts.__depth ?? 0;
  // evaluateSimpleCommand reads env.__byBase / env.__guards / env.opts /
  // env.processEnv, and uses env.HOME for argv0 normalization.
  const simpleEnv = {
    processEnv,
    HOME: processEnv.HOME,
    opts: { unmatched: opts.unmatched ?? "allow", cwd: opts.cwd },
    __byBase: byBase,
    __guards: guards,
  };
  let parsed;
  try {
    parsed = parseShell(input, processEnv);
  } catch (e) {
    if (depth > 0 || containsGuardedWord(input, byBase)) {
      return {
        status: "denied",
        reasons: [{ code: "unparseable", message: `could not parse shell command (${e.message}); refusing because it mentions a guarded command or is nested` }],
        subcommands: [],
      };
    }
    return {
      status: "unguarded",
      reasons: [{ code: "unparseable_ignored", message: `could not parse shell command (${e.message}); no guarded command mentioned` }],
      subcommands: [],
    };
  }
  if (depth > 12) {
    return { status: "denied", reasons: [{ code: "recursion_limit", message: "execution nesting too deep" }], subcommands: [] };
  }
  const subcommands = parsed.commands.map((cmd) => {
    const v = evaluateSimpleCommand(cmd, simpleEnv, String(input), depth);
    return { argv: v.argv ?? [], status: v.status, reasons: v.reasons, ...(v.guard ? { guard: describeGuard(v.guard) } : {}), ...(v.wrappers?.length ? { wrappers: v.wrappers } : {}), ...(cmd.via ? { via: cmd.via } : {}) };
  });
  const denied = subcommands.find((c) => c.status === "denied");
  const anyGuarded = subcommands.some((c) => c.status !== "unguarded");
  const reasons = [];
  for (const c of subcommands) for (const r of c.reasons) reasons.push({ ...r, subcommand: c.argv.join(" ") || "(empty)" });
  return {
    status: denied ? "denied" : anyGuarded ? "allowed" : "unguarded",
    reasons,
    subcommands,
  };
}

export function describeGuard(guard) {
  return {
    command: guard.command,
    ...(guard.effect === "deny" ? { effect: "deny" } : {}),
    pattern: guard.sourcePattern,
    source: guard.source,
    requiredFlags: guard.requiredFlags.map((f) => ({ name: f.name, form: f.form, ...(f.value !== undefined ? { value: f.value } : {}), ...(f.valuePattern !== undefined ? { valuePattern: f.valuePattern } : {}) })),
  };
}

// Human + JSON rendering in the spirit of `nono why`.
export function formatWhy(input, verdict, opts = {}) {
  const status = verdict.status === "denied" ? "DENIED" : verdict.status === "allowed" ? "ALLOWED" : "ALLOWED (unguarded)";
  if (opts.json) {
    return JSON.stringify({
      status: verdict.status === "denied" ? "denied" : "allowed",
      guarded: verdict.status !== "unguarded",
      command: input,
      reasons: verdict.reasons,
      subcommands: verdict.subcommands,
    }, null, 2);
  }
  const lines = [`${status}  ${input}`];
  if (!verdict.reasons.length && verdict.status === "unguarded") {
    lines.push("  no guard covers this command; OpenCode permissions decide");
  }
  const seen = new Set();
  for (const r of verdict.reasons) {
    const key = r.code + "|" + r.message;
    if (seen.has(key)) continue;
    seen.add(key);
    lines.push(`  [${r.code}] ${r.message}`);
  }
  for (const c of verdict.subcommands ?? []) {
    if (c.guard?.pattern) lines.push(`  guard: ${c.guard.pattern}${c.guard.source ? `  (${c.guard.source})` : ""}`);
  }
  return lines.join("\n");
}

// Convenience used by hooks/tools: true when this verdict must block.
// Evaluate an already-split argv (command name + args) against the guards.
// Used by the PATH alias/shim wrappers, which receive final argv tokens
// from the shell (no shell parsing and no script-content evaluation).
// Decision order matches evaluateCommandString: deny guards first, then
// allow guards, then the policy default (unmatched).
// opts: { unmatched, cwd, env, resolveExecutable? }
export function evaluateArgv(command, args, guards, opts = {}) {
  const processEnv = opts.env ?? process.env;
  const cwd = opts.cwd ?? process.cwd();
  const byBase = guardsByBase(guards);
  const commandName = String(command);
  const base = basenameOf(normalizeCommandPath(commandName, processEnv));
  const all = byBase.get(base) ?? [];
  const denyGuards = all.filter((g) => g.effect === "deny");
  const candidates = all.filter((g) => g.effect !== "deny");
  const argvTokens = [
    { value: commandName, dynamic: false, subs: [] },
    ...args.map((a) => ({ value: String(a), dynamic: false, subs: [] })),
  ];
  const values = argvTokens.map(tokenText);
  const argValues = values.slice(1);

  for (const dg of denyGuards) {
    if (matchSegments(dg.segments, argValues)) {
      return {
        status: "denied",
        reasons: [{ code: "denied_by_guard", message: `matches deny guard "${dg.sourcePattern ?? dg.command}"` }],
        argv: values,
        guard: dg,
      };
    }
  }
  if (!candidates.length) {
    if (opts.unmatched === "deny") {
      return {
        status: "denied",
        reasons: [{ code: "no_matching_guard", message: `no guard allows "${commandName}" (unmatched: deny)` }],
        argv: values,
      };
    }
    return { status: "unguarded", reasons: [], argv: values };
  }
  const ctx = {
    envAssigns: [],
    spoofedName: undefined,
    resolveExecutable: opts.resolveExecutable ?? ((a0) => resolveExecutablePath(a0, cwd, processEnv)),
  };
  let best = null;
  for (const guard of candidates) {
    const failures = evaluateAgainstGuard(guard, argvTokens, ctx);
    if (failures.length === 0) {
      return {
        status: "allowed",
        reasons: [{ code: "guard_match", message: `matches guard "${guard.sourcePattern ?? guard.command}"` }],
        argv: values,
        guard,
      };
    }
    if (!best || failures.length < best.failures.length) best = { guard, failures };
  }
  return { status: "denied", reasons: best.failures, argv: values, guard: best.guard };
}

export function isBlockingVerdict(verdict, state) {
  if (state?.broken) return true;
  return verdict.status === "denied";
}
