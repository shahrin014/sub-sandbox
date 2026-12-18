// Integration with a real `nono` binary (gated on NONO_BIN).
// Verifies that profiles exported by sub-sandbox are accepted by nono
// itself and that `nono why` reaches the same verdicts as the plugin.
// Usage: NONO_BIN=/path/to/nono npm run test:integration

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const NONO_BIN = process.env.NONO_BIN;
const bin = resolve("bin/sub-sandbox.js");
const opts = { skip: !NONO_BIN && "set NONO_BIN=/path/to/nono to run the real-nono integration test" };

async function run(binPath, args, optsEnv) {
  try {
    const { stdout, stderr } = await execFileAsync(binPath, args, { timeout: 60_000, env: optsEnv });
    return { code: 0, stdout, stderr };
  } catch (e) {
    return { code: e.code ?? 1, stdout: e.stdout ?? "", stderr: e.stderr ?? "" };
  }
}

test("exported profile validates under real nono and nono why agrees", opts, async () => {
  const home = mkdtempSync(join(tmpdir(), "sub-sandbox-nono-"));
  const configHome = join(home, ".config");
  const profilesDir = join(configHome, "nono", "profiles");
  mkdirSync(profilesDir, { recursive: true });
  const profilePath = join(profilesDir, "sub-sandbox-test.json");

  const exp = await run(process.execPath, [bin, "export", "--name=sub-sandbox-test", "--guard=mycommand * --parameter=value1", `--out=${profilePath}`], process.env);
  assert.equal(exp.code, 0, exp.stderr);

  const env = { ...process.env, XDG_CONFIG_HOME: configHome, HOME: home };

  const validate = await run(NONO_BIN, ["profile", "validate", profilePath], env);
  assert.equal(validate.code, 0, `nono profile validate failed:\n${validate.stdout}\n${validate.stderr}`);
  assert.match(validate.stdout + validate.stderr, /valid/);

  const whyGood = await run(NONO_BIN, ["--silent", "why", "--json", "--profile", "sub-sandbox-test", "--command", "mycommand", "--", "--parameter=value1"], env);
  const goodJson = JSON.parse(whyGood.stdout.slice(whyGood.stdout.indexOf("{")));
  assert.equal(goodJson.status, "allowed");

  const whyEvil = await run(NONO_BIN, ["--silent", "why", "--json", "--profile", "sub-sandbox-test", "--command", "mycommand", "--", "--parameter=evil"], env);
  const evilJson = JSON.parse(whyEvil.stdout.slice(whyEvil.stdout.indexOf("{")));
  assert.equal(evilJson.status, "denied");
});
