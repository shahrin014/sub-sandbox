// Shared helpers for the scenario tests: load a scenario's standard
// permissions through the real config loader, and evaluate a nono
// invocation_policy with nono's own decision semantics (no execution).

import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadGuardConfig } from "../../src/config.js";
import { exportNonoProfile } from "../../src/nono.js";

// Write permissions as a throwaway project's opencode.json and load guards
// exactly as the plugin would (fromPermissions path). The temp HOME/XDG
// dirs are isolated so no host config leaks in.
export function loadPermissions(permissions, profileName) {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-scenario-"));
  const project = join(root, "project");
  const home = join(root, "home");
  mkdirSync(join(home, ".config", "opencode"), { recursive: true });
  mkdirSync(project, { recursive: true });
  writeFileSync(join(project, "opencode.json"), JSON.stringify({ permissions }));
  const env = {
    HOME: home,
    XDG_CONFIG_HOME: join(home, ".config"),
    PATH: process.env.PATH ?? "",
  };
  const loaded = loadGuardConfig({ options: {}, cwd: project, env });
  if (loaded.errors.length) throw new Error(`failed to load permissions: ${loaded.errors.join("; ")}`);
  const { profile } = exportNonoProfile({ guards: loaded.guards, profileName });
  const commands = profile.command_policies?.commands ?? {};
  const policiesByCommand = {};
  for (const [name, def] of Object.entries(commands)) {
    policiesByCommand[name] = def.from?.session?.invocation_policy;
  }
  return { loaded, profile, policiesByCommand };
}

export function loadScenario(scenario) {
  const { loaded, profile, policiesByCommand } = loadPermissions(scenario.given.permissions, scenario.id);
  return { loaded, profile, policy: policiesByCommand[scenario.command] };
}

// nono `why` verdict for one subcommand under a whole profile's policies.
// When command mediation is active (any command_policies.commands), a
// command absent from it answers denied ("command_not_policy_controlled"):
// `why` is answering the mediated-edge query ("may this run through a
// command-policy edge?"), not the runtime question. At runtime nono lets
// unlisted commands continue unmediated under the session sandbox
// (profile-authoring guide: "Commands that are not mediated by this
// command policy continue to use the session sandbox's network policy") —
// which is exactly the plugin's unmatched pass-through. The scenario
// tables use why-verdicts; the runtime equivalence is noted per case.
export function nonoVerdictFor(policiesByCommand, command, args) {
  const policy = policiesByCommand[command];
  if (!policy) return Object.keys(policiesByCommand).length ? "deny" : "allow";
  return evaluateNonoPolicy(policy, args);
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
