// Integration with a real `nono` binary (gated on NONO_BIN).
// For every scenario in test/scenarios/nono-scenarios.js: export the
// translation to a nono profile, validate it with `nono profile validate`,
// then check each argv case with `nono why --json` — the exact feature
// this suite exists to exercise. Commands are never executed; `nono why`
// is a pure policy query. Run only in environments that permit spawning
// the binary (see AGENTS.md).
// Usage: NONO_BIN=/path/to/nono npm run test:integration

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { PERMUTATION_SCENARIOS, SCENARIOS } from "../scenarios/nono-scenarios.js";
import { loadPermissions } from "../scenarios/helpers.js";
import { exportNonoProfile } from "../../src/nono.js";

const execFileAsync = promisify(execFile);
const NONO_BIN = process.env.NONO_BIN;
const bin = resolve("bin/sub-sandbox.js");
const opts = { skip: !NONO_BIN && "set NONO_BIN=/path/to/nono to run the real-nono integration test" };

async function run(binPath, args, env) {
  try {
    const { stdout, stderr } = await execFileAsync(binPath, args, { timeout: 60_000, env });
    return { code: 0, stdout, stderr };
  } catch (e) {
    return { code: e.code ?? 1, stdout: e.stdout ?? "", stderr: e.stderr ?? "" };
  }
}

for (const scenario of SCENARIOS) {
  test(`nono why [${scenario.id}]: ${scenario.title}`, opts, async () => {
    const home = mkdtempSync(join(tmpdir(), "sub-sandbox-nono-"));
    const configHome = join(home, ".config");
    const profilesDir = join(configHome, "nono", "profiles");
    mkdirSync(profilesDir, { recursive: true });
    const profilePath = join(profilesDir, `${scenario.id}.json`);
    const env = { ...process.env, XDG_CONFIG_HOME: configHome, HOME: home };

    // Export from the guards loaded from the scenario's standard
    // permissions (same load path as the unit translation tests).
    const { loadScenario } = await import("../scenarios/helpers.js");
    const { loaded } = loadScenario(scenario);
    const { exportNonoProfile } = await import("../../src/nono.js");
    const { profile } = exportNonoProfile({ guards: loaded.guards, profileName: scenario.id });
    const { writeFileSync } = await import("node:fs");
    writeFileSync(profilePath, JSON.stringify(profile, null, 2));

    const validate = await run(NONO_BIN, ["profile", "validate", profilePath], env);
    assert.equal(validate.code, 0, `nono profile validate failed:\n${validate.stdout}\n${validate.stderr}`);

    for (const c of scenario.cases) {
      const why = await run(NONO_BIN, [
        "--silent", "why", "--json", "--profile", scenario.id,
        "--command", scenario.command, "--", ...c.argv,
      ], env);
      const out = why.stdout.slice(why.stdout.indexOf("{"));
      const verdict = JSON.parse(out);
      // nono why reports "allowed" / "denied"; scenarios use "allow" / "deny".
      const normalized = verdict.status === "denied" ? "deny" : verdict.status === "allowed" ? "allow" : verdict.status;
      assert.equal(normalized, c.nono, `nono why argv=[${c.argv.join(" ")}] (${c.note})`);
    }
  });
}

// HTTP method policies: the exported endpoint_policy profile must
// validate under real nono, and `nono why --host` (which evaluates as
// GET) must agree with the compiled policy for GET requests. Non-GET
// method decisions cannot be queried through `nono why --host`, which
// is why sub-sandbox has its own why-http check; the proxy evaluation
// order those decisions rely on is pinned in the unit tests.
test("nono validates exported HTTP endpoint_policy and GET why agrees", opts, async () => {
  const home = mkdtempSync(join(tmpdir(), "sub-sandbox-nono-http-"));
  const profilesDir = join(home, ".config", "nono", "profiles");
  mkdirSync(profilesDir, { recursive: true });
  const profilePath = join(profilesDir, "http-policy.json");
  const env = { ...process.env, XDG_CONFIG_HOME: join(home, ".config"), HOME: home };
  const { writeFileSync } = await import("node:fs");
  const { exportNonoProfile: exportProfile } = await import("../../src/nono.js");
  const { profile, errors } = exportProfile({
    guards: [],
    profileName: "http-policy",
    httpPolicies: [{
      resource: "https://api.example.com/v1/**",
      domain: "api.example.com",
      path: "/v1/**",
      methods: { GET: "allow", POST: "deny" },
      source: "opencode.jsonc",
    }],
  });
  assert.deepEqual(errors, []);
  writeFileSync(profilePath, JSON.stringify(profile, null, 2));

  const validate = await run(NONO_BIN, ["profile", "validate", profilePath], env);
  assert.equal(validate.code, 0, `nono profile validate failed:\n${validate.stdout}\n${validate.stderr}`);

  const getWhy = async (url) => {
    const why = await run(NONO_BIN, [
      "--silent", "why", "--json", "--profile", "http-policy", "--host", url,
    ], env);
    return JSON.parse(why.stdout.slice(why.stdout.indexOf("{")));
  };
  assert.equal((await getWhy("https://api.example.com/v1/items")).status, "allowed");
  assert.equal((await getWhy("https://api.example.com/other")).status, "denied");
  assert.equal((await getWhy("https://other.example.com/v1/items")).status, "denied");
});

// Compound permutations: export once per scenario, validate, then ask
// `nono why` about every subcommand of every compound line. Overall
// nono verdict for a line = deny if any subcommand denies.
for (const scenario of PERMUTATION_SCENARIOS) {
  test(`nono why permutations [${scenario.id}]: ${scenario.title}`, opts, async () => {
    const home = mkdtempSync(join(tmpdir(), "sub-sandbox-nono-"));
    const configHome = join(home, ".config");
    const profilesDir = join(configHome, "nono", "profiles");
    mkdirSync(profilesDir, { recursive: true });
    const profilePath = join(profilesDir, `${scenario.id}.json`);
    const env = { ...process.env, XDG_CONFIG_HOME: configHome, HOME: home };

    const { loaded } = loadPermissions(scenario.given.permissions, scenario.id);
    const { profile } = exportNonoProfile({ guards: loaded.guards, profileName: scenario.id });
    const { writeFileSync } = await import("node:fs");
    writeFileSync(profilePath, JSON.stringify(profile, null, 2));

    const validate = await run(NONO_BIN, ["profile", "validate", profilePath], env);
    assert.equal(validate.code, 0, `nono profile validate failed:\n${validate.stdout}\n${validate.stderr}`);

    for (const c of scenario.cases) {
      let overall = "allow";
      for (const [command, argv] of c.subs) {
        const why = await run(NONO_BIN, [
          "--silent", "why", "--json", "--profile", scenario.id,
          "--command", command, "--", ...argv,
        ], env);
        const out = why.stdout.slice(why.stdout.indexOf("{"));
        const verdict = JSON.parse(out);
        const normalized = verdict.status === "denied" ? "deny" : verdict.status === "allowed" ? "allow" : verdict.status;
        if (normalized === "deny") overall = "deny";
      }
      assert.equal(overall, c.nono, `nono why overall for "${c.line}" (${c.note})`);
    }
  });
}
