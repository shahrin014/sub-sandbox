// Guard configuration loading.
//
// Sources (all additive):
//  1. options.profile  - nono-shaped profile JSON file(s); guards come from
//     command_policies invocation policies and the x-sub-sandbox extension.
//  2. options.guards   - glob strings or explicit guard objects.
//  3. opencode config  - shell allow rules from opencode.json(c) files,
//     tightened into guards (disable with options.fromPermissions: false).

import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, parse as parsePath, resolve } from "node:path";
import {
  compileExplicitGuard,
  compilePatternGuard,
  GuardCompileError,
  tokenizePattern,
} from "./guard.js";
import { parseJsonc } from "./jsonc.js";
import { extensionToGuards, profileToGuards } from "./nono.js";

function readJsoncFile(path) {
  return parseJsonc(readFileSync(path, "utf8"), path);
}

export function globalOpencodeConfigDir(env = process.env) {
  const base = env.XDG_CONFIG_HOME || join(env.HOME || homedir(), ".config");
  return join(base, "opencode");
}

// Candidate opencode config files in load order (lowest precedence first):
// global config, then each ancestor directory of cwd from the filesystem
// root down, direct file before .opencode/ file within a directory.
export function opencodeConfigCandidates(cwd, env = process.env) {
  const dirs = [];
  const root = parsePath(cwd).root;
  const parts = resolve(cwd).slice(root.length).split("/").filter(Boolean);
  let cur = root;
  dirs.push(cur);
  for (const p of parts) { cur = join(cur, p); dirs.push(cur); }
  const files = [];
  const globalDir = globalOpencodeConfigDir(env);
  for (const name of ["opencode.json", "opencode.jsonc"]) files.push(join(globalDir, name));
  for (const dir of dirs) {
    files.push(join(dir, "opencode.json"));
    files.push(join(dir, "opencode.jsonc"));
    files.push(join(dir, ".opencode", "opencode.json"));
    files.push(join(dir, ".opencode", "opencode.jsonc"));
  }
  return [...new Set(files)].filter((f) => existsSync(f));
}

function collectPermissionRules(config) {
  const rules = [];
  const pushArray = (arr) => {
    if (!Array.isArray(arr)) return;
    for (const r of arr) {
      if (r && typeof r === "object" && typeof r.resource === "string" && typeof r.effect === "string") {
        if (r.action === "shell" || r.action === "bash") {
          rules.push({ resource: r.resource, effect: r.effect });
        }
      }
    }
  };
  pushArray(config?.permissions);
  const agents = config?.agents;
  if (agents && typeof agents === "object") {
    for (const agent of Object.values(agents)) pushArray(agent?.permissions);
  }
  // V1 shape: permission.bash as a string or pattern->effect map
  const v1 = config?.permission?.bash;
  if (typeof v1 === "string") rules.push({ resource: "*", effect: v1 });
  else if (v1 && typeof v1 === "object") {
    for (const [pattern, effect] of Object.entries(v1)) {
      if (typeof effect === "string") rules.push({ resource: pattern, effect });
    }
  }
  return rules;
}

// Effective shell rules by identical-resource last-match-wins, mirroring
// OpenCode's ordering for identical patterns.
export function effectiveShellRules(configsInOrder) {
  const lastEffect = new Map();
  const order = [];
  for (const cfg of configsInOrder) {
    for (const rule of collectPermissionRules(cfg)) {
      if (!lastEffect.has(rule.resource)) order.push(rule.resource);
      lastEffect.set(rule.resource, rule.effect);
    }
  }
  return {
    allow: order.filter((r) => lastEffect.get(r) === "allow"),
    deny: order.filter((r) => lastEffect.get(r) === "deny"),
  };
}

export function effectiveAllowResources(configsInOrder) {
  return effectiveShellRules(configsInOrder).allow;
}

function loadFromPermissions(cwd, env, warnings) {
  const guards = [];
  const files = opencodeConfigCandidates(cwd, env);
  if (!files.length) return guards;
  const configs = [];
  for (const f of files) {
    try { configs.push(readJsoncFile(f)); }
    catch (e) { warnings.push(`could not parse opencode config ${f}: ${e.message}`); }
  }
  const { allow, deny } = effectiveShellRules(configs);
  const compileAll = (resources, effect) => {
    for (const resource of resources) {
      let head;
      try {
        const toks = tokenizePattern(resource);
        head = toks[0]?.text;
        if (!head || (!toks[0].quoted && (head.includes("*") || head.includes("?")))) {
          warnings.push(`permission ${effect} "${resource}" has no literal command head; not compiled to a guard (use unmatched:"deny" to block it)`);
          continue;
        }
      } catch (e) {
        warnings.push(`permission ${effect} "${resource}" skipped: ${e.message}`);
        continue;
      }
      try {
        guards.push(compilePatternGuard(resource, `opencode permission: ${resource}`, effect));
      } catch (e) {
        if (e instanceof GuardCompileError) warnings.push(`permission ${effect} "${resource}" skipped: ${e.message}`);
        else throw e;
      }
    }
  };
  compileAll(allow, "allow");
  compileAll(deny, "deny");
  return guards;
}

function dedupeGuards(guards) {
  const seen = new Set();
  const out = [];
  for (const g of guards) {
    const key = [g.effect ?? "allow", g.commandBase, g.executable ?? "", JSON.stringify(g.segments), JSON.stringify(g.requiredFlags.map((f) => [f.name, f.form, f.value ?? f.valuePattern ?? "", f.repeatable]))].join("|");
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(g);
  }
  return out;
}

// Load the full guard configuration.
// opts: {options, cwd, env}
// Returns {guards, unmatched, sources, warnings, errors, profiles}
// errors non-empty means explicit configuration is broken (fail closed).
export function loadGuardConfig({ options = {}, cwd = process.cwd(), env = process.env } = {}) {
  const guards = [];
  const warnings = [];
  const errors = [];
  const sources = [];
  const profiles = [];
  let unmatched = null;

  const profilePaths = options.profile === undefined ? [] : Array.isArray(options.profile) ? options.profile : [options.profile];
  for (const p of profilePaths) {
    const abs = resolve(cwd, String(p));
    sources.push({ kind: "profile", detail: abs });
    let profile;
    try {
      profile = readJsoncFile(abs);
    } catch (e) {
      errors.push(`could not load profile ${abs}: ${e.message}`);
      continue;
    }
    profiles.push(profile);
    const fromProfile = profileToGuards(profile, abs);
    guards.push(...fromProfile.guards);
    warnings.push(...fromProfile.warnings);
    const fromExt = extensionToGuards(profile, abs);
    guards.push(...fromExt.guards);
    warnings.push(...fromExt.warnings);
    if (unmatched === null && fromExt.unmatched) unmatched = fromExt.unmatched;
  }

  if (options.guards !== undefined) {
    sources.push({ kind: "options.guards", detail: `${Array.isArray(options.guards) ? options.guards.length : 0} entries` });
    const entries = Array.isArray(options.guards) ? options.guards : [options.guards];
    for (const entry of entries) {
      try {
        guards.push(typeof entry === "string" ? compilePatternGuard(entry, "plugin options") : compileExplicitGuard(entry, "plugin options"));
      } catch (e) {
        if (e instanceof GuardCompileError) errors.push(`invalid guard in plugin options ${JSON.stringify(entry)}: ${e.message}`);
        else throw e;
      }
    }
  }

  if (options.fromPermissions !== false) {
    const permGuards = loadFromPermissions(cwd, env, warnings);
    if (permGuards.length) sources.push({ kind: "opencode permissions", detail: `${permGuards.length} allow rule(s) tightened` });
    guards.push(...permGuards);
  }

  if (typeof options.unmatched === "string") unmatched = options.unmatched;
  if (unmatched === null) unmatched = "allow";
  if (unmatched !== "allow" && unmatched !== "deny") {
    errors.push(`invalid unmatched mode "${unmatched}" (expected "allow" or "deny")`);
    unmatched = "allow";
  }

  return { guards: dedupeGuards(guards), unmatched, sources, warnings, errors, profiles };
}
