// Translation between sub-sandbox guards and nono profile JSON.
//
// Export direction (guard -> profile): each guard becomes one
// command_policies.commands.<name>.from.session.invocation_policy with
// default "deny". nono argv matchers are single literal sequences
// (exact / prefix / contains), so translation is necessarily an
// approximation of the full glob segment semantics; every dropped
// constraint is recorded in the rule reason and in export notes. The
// plugin-side guard remains the exact enforcement point.
//
// Import direction (profile -> guards): allow rules of a nono profile's
// session invocation policy are converted back into guards, so a profile
// authored for nono also drives the OpenCode plugin.

import {
  buildGuard,
  compileExplicitGuard,
  GuardCompileError,
  matcherToSegments,
} from "./guard.js";
import { applyHttpPoliciesToProfile } from "./http.js";
import { basenameOf } from "./shell.js";

function literalRuns(segments) {
  const runs = [];
  let cur = [];
  const flush = () => { if (cur.length) { runs.push(cur); cur = []; } };
  for (const seg of segments) {
    if (seg.type === "token" && !seg.glob) cur.push(seg.raw);
    else flush();
  }
  flush();
  return runs;
}

function isAllLiteral(segments) {
  return segments.every((s) => s.type === "token" && !s.glob);
}

// Choose the nono argv matcher for one guard.
// Returns {argv, notes}
function guardToMatcher(guard) {
  const notes = [];
  const segs = guard.segments;
  const hasAny = segs.some((s) => s.type === "any");
  const hasGlobToken = segs.some((s) => s.type === "token" && s.glob);

  if (!hasAny && isAllLiteral(segs)) {
    return { argv: { exact: segs.map((s) => s.raw) }, notes };
  }
  // literal prefix + single trailing *  ->  prefix
  const trailingAnyOnly =
    segs.length >= 1 &&
    segs[segs.length - 1].type === "any" &&
    segs.slice(0, -1).every((s) => s.type === "token" && !s.glob) &&
    !segs.slice(0, -1).some((s) => s.type === "any");
  if (trailingAnyOnly) {
    const toks = segs.slice(0, -1).map((s) => s.raw);
    if (toks.length) return { argv: { prefix: toks }, notes };
    return { argv: { contains: [] }, notes: [...notes, "pattern allows any arguments"] };
  }
  const runs = literalRuns(segs);
  if (!runs.length) {
    if (hasGlobToken) notes.push("glob argument tokens cannot be expressed in a nono matcher; rule allows any arguments for this command");
    return { argv: { contains: [] }, notes };
  }
  // Prefer the run carrying a mandatory --flag=value token; else longest.
  let chosen = null;
  for (const run of runs) {
    if (run.some((t) => /^--[A-Za-z0-9][A-Za-z0-9_-]*=/.test(t))) { chosen = run; break; }
  }
  if (!chosen) {
    chosen = runs.reduce((a, b) => (b.length > a.length ? b : a), runs[0]);
  }
  if (runs.length > 1) {
    const dropped = runs.filter((r) => r !== chosen).map((r) => r.join(" "));
    notes.push(`only the mandatory sequence "${chosen.join(" ")}" is enforceable by nono; these pattern parts are plugin-enforced only: ${dropped.join(" | ")}`);
  }
  if (hasGlobToken) notes.push("glob argument tokens cannot be expressed in a nono matcher and are plugin-enforced only");
  const lastSeg = segs[segs.length - 1];
  if (lastSeg.type === "token") {
    notes.push("nono contains matches anywhere in argv; the plugin additionally enforces token position from the glob");
  }
  return { argv: { contains: chosen }, notes };
}

function synthesizedDenies(guard, allGuardsForCommand) {
  const denies = [];
  const notes = [];
  const allowedTokens = new Set();
  for (const g of allGuardsForCommand) {
    for (const s of g.segments) if (s.type === "token" && !s.glob) allowedTokens.add(s.raw);
  }
  for (const req of guard.requiredFlags) {
    if (req.form === "eq") {
      // forbid the split form of a flag whose pattern demands = form
      const t = `--${req.name}`;
      if (!allowedTokens.has(t)) {
        denies.push({ argv: { contains: [t] }, reason: `sub-sandbox: --${req.name} must use --${req.name}=${req.value} form` });
      }
    } else if (req.form === "split") {
      const t = `--${req.name}=${req.value}`;
      if (!allowedTokens.has(t)) {
        denies.push({ argv: { contains: [t] }, reason: `sub-sandbox: --${req.name} must use split form "--${req.name} ${req.value}"` });
      }
    }
  }
  for (const t of guard.denyTokens) {
    if (!t.glob) denies.push({ argv: { contains: [t.raw] }, reason: `sub-sandbox: token "${t.raw}" is forbidden for ${guard.command}` });
    else notes.push(`deny token glob "${t.raw}" cannot be expressed in nono and is plugin-enforced only`);
  }
  for (const name of guard.denyFlags) {
    denies.push({ argv: { contains: [`--${name}`] }, reason: `sub-sandbox: flag --${name} is forbidden` });
    notes.push(`deny flag --${name}: the --${name}=<value> form cannot be enumerated by nono and is plugin-enforced only`);
  }
  for (const seq of guard.denySequences ?? []) {
    if (seq.tokens?.length) denies.push({ argv: { contains: seq.tokens }, reason: `sub-sandbox: forbidden argument sequence "${seq.tokens.join(" ")}"` });
  }
  return { denies, notes };
}

// Export guards as a nono profile object. baseProfile (if given) is kept
// verbatim except that the sub-sandbox extension key is stripped and
// compiled command policies are merged in (deduplicated). Compiled HTTP
// method policies (src/http.js) are merged into network.allow_domain as
// endpoint_policy entries; merge conflicts are returned in errors and
// the affected domain is left untouched.
export function exportNonoProfile({ guards, baseProfile = null, profileName = null, httpPolicies = [] }) {
  const notes = [];
  const errors = [];
  const profile = baseProfile ? structuredClone(baseProfile) : {};
  delete profile["x-sub-sandbox"];
  profile.command_policies = profile.command_policies ?? {};
  const cp = profile.command_policies;
  cp.commands = cp.commands ?? {};

  const byCommand = new Map();
  for (const g of guards) {
    const list = byCommand.get(g.commandBase) ?? [];
    list.push(g);
    byCommand.set(g.commandBase, list);
  }

  for (const [base, cmdGuards] of byCommand) {
    const entry = cp.commands[base] ?? {};
    const pinned = cmdGuards.find((g) => g.executable);
    if (pinned) {
      if (entry.executable && entry.executable !== pinned.executable) {
        notes.push(`command ${base}: base profile pins executable ${entry.executable}, guard pins ${pinned.executable}; guard value kept in entry`);
      }
      entry.executable = pinned.executable;
      const pin = cmdGuards.find((g) => g.sha256);
      if (pin) entry.sha256 = pin.sha256;
    }
    entry.from = entry.from ?? {};
    const session = entry.from.session && typeof entry.from.session === "object" ? entry.from.session : {};
    session.sandbox = session.sandbox ?? {};
    const hadAuthoredPolicy = Boolean(session.invocation_policy && typeof session.invocation_policy === "object");
    const policy = session.invocation_policy ?? {};
    // Commands with any allow guard default to deny (blanket deny);
    // commands with only deny guards keep nono's blanket-allow default.
    // An authored base-profile default is never widened by export.
    const desiredDefault = cmdGuards.some((g) => g.effect !== "deny") ? "deny" : "allow";
    policy.default = hadAuthoredPolicy && policy.default ? policy.default : desiredDefault;
    policy.allow = policy.allow ?? [];
    policy.deny = policy.deny ?? [];

    const ruleKey = (r) => JSON.stringify(r);
    const existingAllow = new Set(policy.allow.map(ruleKey));
    const existingDeny = new Set(policy.deny.map(ruleKey));

    for (const guard of cmdGuards) {
      const { argv, notes: mNotes } = guardToMatcher(guard);
      notes.push(...mNotes.map((n) => `${base}: ${n}`));
      const rule = { argv };
      const desc = guard.sourcePattern ?? guard.command;
      rule.reason = `sub-sandbox guard: ${desc}` + (mNotes.length ? ` (approximated by nono matcher; plugin enforces the full guard)` : "");
      if (guard.effect === "deny") {
        if (!existingDeny.has(ruleKey(rule))) { policy.deny.push(rule); existingDeny.add(ruleKey(rule)); }
        continue;
      }
      if (!existingAllow.has(ruleKey(rule))) { policy.allow.push(rule); existingAllow.add(ruleKey(rule)); }
      const { denies, notes: dNotes } = synthesizedDenies(guard, cmdGuards);
      notes.push(...dNotes.map((n) => `${base}: ${n}`));
      for (const d of denies) {
        if (!existingDeny.has(ruleKey(d))) { policy.deny.push(d); existingDeny.add(ruleKey(d)); }
      }
    }
    session.invocation_policy = policy;
    entry.from.session = session;
    cp.commands[base] = entry;
  }

  if (httpPolicies?.length) {
    const merged = applyHttpPoliciesToProfile(profile, httpPolicies);
    notes.push(...merged.notes);
    errors.push(...merged.errors);
  }

  if (!profile.meta || typeof profile.meta !== "object") profile.meta = {};
  if (!profile.meta.name) profile.meta.name = profileName || "sub-sandbox";
  if (profileName && !baseProfile) profile.meta.name = profileName;
  return { profile, notes, errors };
}

function denyRuleToSequence(rule) {
  const argv = rule?.argv;
  if (!argv || typeof argv !== "object") return null;
  for (const key of ["exact", "prefix", "contains"]) {
    if (Array.isArray(argv[key]) && argv[key].length) return { tokens: argv[key].map(String) };
  }
  return null;
}

function guardFromPolicyRule({ name, rule, source, effect, executable, sha256, warnings }) {
  const isDeny = effect === "deny";
  const label = isDeny ? "deny" : "allow";
  if (!rule?.argv) {
    const fallback = isDeny ? "denying all arguments" : "allowing any arguments";
    warnings.push(`profile ${source}: command "${name}" ${label} rule without an argv matcher is treated as ${fallback}`);
    return buildGuard({
      command: name,
      segments: [{ type: "any" }],
      sourcePattern: `${name} *`,
      source,
      ...(isDeny ? { executable, sha256, effect: "deny" } : {}),
    });
  }
  try {
    const segments = matcherToSegments(rule.argv);
    const patternText = [name, ...quoteTokensForPattern(segments)].join(" ");
    return buildGuard({
      command: name,
      segments,
      sourcePattern: patternText,
      source,
      ...(isDeny ? { effect: "deny" } : {}),
      executable,
      sha256,
    });
  } catch (e) {
    warnings.push(`profile ${source}: command "${name}" ${label} rule skipped: ${e.message}`);
    return null;
  }
}

// Extract guards from a nono-shaped profile object: the session
// invocation_policy allow rules become guards; deny rules become deny
// sequences on the matching guard(s). Non-session caller edges are
// reported in warnings (the plugin enforces the session edge only).
export function profileToGuards(profile, source) {
  const guards = [];
  const warnings = [];
  const cp = profile?.command_policies;
  const commands = cp?.commands;
  if (!commands || typeof commands !== "object") return { guards, warnings };
  for (const [name, def] of Object.entries(commands)) {
    if (!def || typeof def !== "object") continue;
    const executable = typeof def.executable === "string" ? def.executable : null;
    const sha256 = typeof def.sha256 === "string" ? def.sha256 : null;
    let sessionPolicy = null;
    const from = def.from && typeof def.from === "object" ? def.from : {};
    for (const [caller, edge] of Object.entries(from)) {
      if (caller !== "session") {
        warnings.push(`profile ${source}: command "${name}" caller edge "${caller}" is not enforced by the plugin (session edge only); it is preserved in nono export`);
      } else if (edge && typeof edge === "object" && edge.invocation_policy) {
        sessionPolicy = edge.invocation_policy;
      }
    }
    if (!sessionPolicy && def.sandbox && typeof def.sandbox === "object") {
      continue; // sandbox shorthand without argv policy: nothing to guard
    }
    if (!sessionPolicy) continue;
    // Default-allow policies: the deny rules are the meaningful guards
    // (blanket-allow is the absence of restriction). Convert each deny
    // rule to a deny guard; allow rules are redundant under default
    // allow and are not converted (the plugin's allow guards would
    // restrict more than the profile intends).
    const defaultDecision = typeof sessionPolicy.default === "string"
      ? sessionPolicy.default
      : sessionPolicy.default?.decision;
    if (defaultDecision === "allow") {
      if (Array.isArray(sessionPolicy.allow) && sessionPolicy.allow.length) {
        warnings.push(`profile ${source}: command "${name}" uses default allow; its allow rules are redundant and ignored by the plugin (deny rules converted)`);
      }
      for (const rule of sessionPolicy.deny ?? []) {
        const g = guardFromPolicyRule({ name, rule, source, effect: "deny", executable, sha256, warnings });
        if (g) guards.push(g);
      }
      continue;
    }
    if (Array.isArray(sessionPolicy.approve) && sessionPolicy.approve.length) {
      warnings.push(`profile ${source}: command "${name}" has approve rules; the plugin cannot prompt per-command and ignores them (use allow/deny)`);
    }
    const cmdGuards = [];
    for (const rule of sessionPolicy.allow ?? []) {
      const g = guardFromPolicyRule({ name, rule, source, effect: "allow", executable, sha256, warnings });
      if (g) cmdGuards.push(g);
    }
    const denySeqs = [];
    for (const rule of sessionPolicy.deny ?? []) {
      const seq = denyRuleToSequence(rule);
      if (seq) denySeqs.push(seq);
    }
    for (const g of cmdGuards) g.denySequences.push(...denySeqs);
    guards.push(...cmdGuards);
  }
  return { guards, warnings };
}

function quoteTokensForPattern(segments) {
  const out = [];
  for (const s of segments) {
    if (s.type === "any") out.push("*");
    else if (/[\s]/.test(s.raw)) out.push(`"${s.raw.replaceAll('"', '\\"')}"`);
    else out.push(s.raw);
  }
  return out;
}

// Guards from the x-sub-sandbox extension block of a profile (stripped on
// nono export, so profiles fed straight to nono stay valid).
export function extensionToGuards(profile, source) {
  const guards = [];
  const warnings = [];
  const x = profile?.["x-sub-sandbox"];
  if (!x) return { guards, warnings };
  for (const entry of x.guards ?? []) {
    try {
      if (typeof entry === "string") {
        guards.push(compileExplicitGuard({ pattern: entry }, source));
      } else {
        guards.push(compileExplicitGuard(entry, source));
      }
    } catch (e) {
      if (e instanceof GuardCompileError) warnings.push(`profile ${source}: invalid x-sub-sandbox guard ${JSON.stringify(entry)}: ${e.message}`);
      else throw e;
    }
  }
  return { guards, warnings, unmatched: typeof x.unmatched === "string" ? x.unmatched : undefined };
}
