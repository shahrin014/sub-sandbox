// Compound-command permutation scenarios (see PERMUTATION_SCENARIOS in
// test/scenarios/nono-scenarios.js for the readable tables).
// For each scenario: (1) translation — the exported nono policy per
// command matches the expected default + allow/deny matcher sets;
// (2) behavior — every compound case is checked with the plugin `why`
// evaluator on the whole line and with nono's decision semantics per
// subcommand. Nothing is executed. The same tables are verified against
// the real binary in test/integration/nono-binary.test.js.

import { test } from "node:test";
import assert from "node:assert/strict";
import { PERMUTATION_SCENARIOS } from "../scenarios/nono-scenarios.js";
import { loadPermissions, matcherSet, nonoVerdictFor } from "../scenarios/helpers.js";
import { evaluateCommandString } from "../../src/guard.js";

for (const scenario of PERMUTATION_SCENARIOS) {
  test(`translation [${scenario.id}]: ${scenario.title}`, () => {
    const { policiesByCommand } = loadPermissions(scenario.given.permissions, scenario.id);
    assert.deepEqual(
      Object.keys(policiesByCommand).sort(),
      Object.keys(scenario.expectedNonoByCommand).sort(),
      "exactly the expected commands get policies",
    );
    for (const [command, expected] of Object.entries(scenario.expectedNonoByCommand)) {
      const policy = policiesByCommand[command];
      assert.ok(policy, `policy for ${command}`);
      assert.equal(policy.default, expected.default, `${command} default`);
      assert.deepEqual(matcherSet(policy.allow), matcherSet(expected.allow.map((argv) => ({ argv }))), `${command} allow matchers`);
      assert.deepEqual(matcherSet(policy.deny), matcherSet(expected.deny.map((argv) => ({ argv }))), `${command} deny matchers`);
    }
  });

  for (const c of scenario.cases) {
    test(`behavior [${scenario.id}] ${c.line} -> nono:${c.nono} plugin:${c.plugin}`, () => {
      const { loaded, policiesByCommand } = loadPermissions(scenario.given.permissions, scenario.id);
      const nonoOverall = c.subs.some(([cmd, argv]) => nonoVerdictFor(policiesByCommand, cmd, argv) === "deny") ? "deny" : "allow";
      assert.equal(nonoOverall, c.nono, `nono overall (${c.note})`);
      const verdict = evaluateCommandString(c.line, loaded.guards, { unmatched: loaded.unmatched });
      assert.equal(verdict.status === "denied" ? "deny" : "allow", c.plugin, `plugin overall (${c.note})`);
    });
  }
}
