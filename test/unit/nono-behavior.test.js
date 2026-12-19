// Scenario test 2 of 2: behavior.
// The exported nono JSON, evaluated with nono's own decision semantics
// (deny -> approve -> allow -> default; exact/prefix/contains matchers),
// must allow/deny exactly as the scenario table says — and the plugin's
// stricter guard verdict is pinned alongside, with divergences called
// out in the scenario notes. This is the same table the gated real-nono
// suite checks with `nono why` (test/integration/nono-binary.test.js).
// No command is ever executed: both sides are pure verdict functions.

import { test } from "node:test";
import assert from "node:assert/strict";
import { SCENARIOS } from "../scenarios/nono-scenarios.js";
import { evaluateNonoPolicy, loadScenario } from "../scenarios/helpers.js";
import { evaluateCommandString } from "../../src/guard.js";

for (const scenario of SCENARIOS) {
  for (const c of scenario.cases) {
    test(`behavior [${scenario.id}] argv=[${c.argv.join(" ")}] -> nono:${c.nono} plugin:${c.plugin}`, () => {
      const { loaded, policy } = loadScenario(scenario);
      assert.equal(evaluateNonoPolicy(policy, c.argv), c.nono, `nono verdict (${c.note})`);
      const cmdline = [scenario.command, ...c.argv].join(" ");
      const verdict = evaluateCommandString(cmdline, loaded.guards, { unmatched: loaded.unmatched });
      const pluginVerdict = verdict.status === "denied" ? "deny" : "allow";
      assert.equal(pluginVerdict, c.plugin, `plugin verdict (${c.note})`);
    });
  }
}
