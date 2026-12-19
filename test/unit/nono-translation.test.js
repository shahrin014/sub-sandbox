// Scenario test 1 of 2: translation.
// Standard OpenCode shell permissions (scenario `given.permissions`) must
// compile to exactly the expected nono invocation_policy JSON: the policy
// default plus the allow/deny argv matcher sets. Read the scenario table
// in test/scenarios/nono-scenarios.js — each test name prints the scenario
// so failures point at the human-readable case.

import { test } from "node:test";
import assert from "node:assert/strict";
import { SCENARIOS } from "../scenarios/nono-scenarios.js";
import { loadScenario, matcherSet } from "../scenarios/helpers.js";

for (const scenario of SCENARIOS) {
  test(`translation [${scenario.id}]: ${scenario.title}`, () => {
    const { policy } = loadScenario(scenario);
    assert.ok(policy, `expected an invocation_policy for ${scenario.command}`);
    assert.equal(policy.default, scenario.expectedNono.default, "policy default");
    assert.deepEqual(matcherSet(policy.allow), matcherSet(scenario.expectedNono.allow.map((argv) => ({ argv }))), "allow argv matchers");
    assert.deepEqual(matcherSet(policy.deny), matcherSet(scenario.expectedNono.deny.map((argv) => ({ argv }))), "deny argv matchers");
    for (const rule of [...(policy.allow ?? []), ...(policy.deny ?? [])]) {
      assert.ok(typeof rule.reason === "string" && rule.reason.startsWith("sub-sandbox"), `rule carries its provenance reason: ${JSON.stringify(rule)}`);
    }
  });
}
