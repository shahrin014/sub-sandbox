// Shared helpers for the scenario tests: load a scenario's standard
// permissions through the real config loader, and evaluate a nono
// invocation_policy with nono's own decision semantics (no execution).

import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadGuardConfig } from "../../src/config.js";
import { exportNonoProfile } from "../../src/nono.js";

// Write the scenario's permissions as a throwaway project's opencode.json
// and load guards exactly as the plugin would (fromPermissions path).
// The temp HOME/XDG dirs are isolated so no host config leaks in.
export function loadScenario(scenario) {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-scenario-"));
  const project = join(root, "project");
  const home = join(root, "home");
  mkdirSync(join(home, ".config", "opencode"), { recursive: true });
  mkdirSync(project, { recursive: true });
  writeFileSync(join(project, "opencode.json"), JSON.stringify({ permissions: scenario.given.permissions }));
  const env = {
    HOME: home,
    XDG_CONFIG_HOME: join(home, ".config"),
    PATH: process.env.PATH ?? "",
  };
  const loaded = loadGuardConfig({ options: {}, cwd: project, env });
  if (loaded.errors.length) throw new Error(`scenario ${scenario.id} failed to load: ${loaded.errors.join("; ")}`);
  const { profile } = exportNonoProfile({ guards: loaded.guards, profileName: scenario.id });
  const policy = profile.command_policies?.commands?.[scenario.command]?.from?.session?.invocation_policy;
  return { loaded, profile, policy };
}

// --- nono invocation_policy semantics -------------------------------------
// nono evaluates, in order: deny rules, approve rules, allow rules, then
// the policy default (see nono's profile-authoring guide and
// crates/nono-cli/src/tool-sandbox/policy.rs: argv_matcher_matches).
// Matchers compare whole argv tokens after the command name:
//   exact:    argv must equal the list
//   prefix:   argv must start with the list (empty prefix matches all)
//   contains: list must appear as a contiguous subsequence (empty matches all)
// A rule matches when its argv matcher (if any) matches AND every env
// matcher (if any) matches. Scenarios use argv only.

function argvMatches(matcher, args) {
  if (matcher.exact) {
    return args.length === matcher.exact.length && matcher.exact.every((t, i) => t === args[i]);
  }
  if (matcher.prefix) {
    return args.length >= matcher.prefix.length && matcher.prefix.every((t, i) => t === args[i]);
  }
  if (matcher.contains) {
    if (matcher.contains.length === 0) return true;
    outer: for (let i = 0; i + matcher.contains.length <= args.length; i++) {
      for (let j = 0; j < matcher.contains.length; j++) {
        if (args[i + j] !== matcher.contains[j]) continue outer;
      }
      return true;
    }
    return false;
  }
  return false;
}

function ruleMatches(rule, args, env) {
  const argvOk = !rule.argv || argvMatches(rule.argv, args);
  const envOk = Object.entries(rule.env ?? {}).every(([name, m]) => {
    if (m.equals !== undefined) return env[name] === m.equals;
    return (m.one_of ?? []).includes(env[name]);
  });
  return argvOk && envOk;
}

// Returns "allow" | "deny" | "approve" for argv under policy, following
// nono's evaluation order. Pure: never executes anything.
export function evaluateNonoPolicy(policy, args, env = {}) {
  if (!policy) return "allow"; // no command policy: mediation inactive
  for (const rule of policy.deny ?? []) if (ruleMatches(rule, args, env)) return "deny";
  for (const rule of policy.approve ?? []) if (ruleMatches(rule, args, env)) return "approve";
  for (const rule of policy.allow ?? []) if (ruleMatches(rule, args, env)) return "allow";
  const d = typeof policy.default === "string" ? policy.default : policy.default?.decision;
  return d ?? "deny";
}

export function matcherSet(rules) {
  return (rules ?? []).map((r) => JSON.stringify(r.argv)).sort();
}
