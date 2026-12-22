import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createReporter } from "../../src/report.js";

const bin = resolve("bin/sub-sandbox.js");

function run(args, cwd, env) {
  try {
    const out = execFileSync(process.execPath, [bin, ...args], {
      cwd,
      env: env ? { ...process.env, ...env } : process.env,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status ?? 1, out: (e.stdout ?? "").toString() + (e.stderr ?? "").toString() };
  }
}

test("cli why: allowed exits 0, denied exits 1, --json is machine readable", () => {
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-cli-"));
  const ok = run(["why", "--guard=mycommand * --parameter=value1", "--command=mycommand --parameter=value1"], dir);
  assert.equal(ok.code, 0, ok.out);
  assert.match(ok.out, /ALLOWED/);

  const bad = run(["why", "--guard=mycommand * --parameter=value1", "--command=mycommand --parameter=evil"], dir);
  assert.equal(bad.code, 1, bad.out);

  const json = run(["why", "--guard=mycommand * --parameter=value1", "--json", "--command=mycommand --parameter=evil"], dir);
  assert.equal(JSON.parse(json.out).status, "denied");
});

test("cli why accepts argv after -- like nono why --command", () => {
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-cli-"));
  const r = run(["why", "--guard=mycommand * --parameter=value1", "--", "mycommand", "--parameter=value1"], dir);
  assert.equal(r.code, 0, r.out);
});

test("cli why combines repeated --guard flags", () => {
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-cli-"));
  const ok = run(["why", "--guard=mycommand * --parameter=value1", "--guard=other * --flag=x", "--command=other --flag=x"], dir);
  assert.equal(ok.code, 0, ok.out);
  const bad = run(["why", "--guard=mycommand * --parameter=value1", "--guard=other * --flag=x", "--command=other --flag=y"], dir);
  assert.equal(bad.code, 1, bad.out);
});

test("cli export writes a nono profile; cli guards lists compiled guards", () => {
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-cli-"));
  const exp = run(["export", "--guard=mycommand * --parameter=value1"], dir);
  assert.equal(exp.code, 0, exp.out);
  const profile = JSON.parse(exp.out.slice(exp.out.indexOf("{")));
  assert.equal(profile.command_policies.commands.mycommand.from.session.invocation_policy.default, "deny");

  const list = run(["guards", "--guard=mycommand * --parameter=value1"], dir);
  assert.equal(list.code, 0, list.out);
  assert.ok(JSON.parse(list.out).guards.length === 1);
});

test("cli report reads finalized and live session reports", () => {
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-cli-report-"));
  const reportDir = join(dir, "audit");
  const reporter = createReporter({ dir: reportDir, enabled: true }, { cwd: dir });
  reporter.recordDenial({
    sessionID: "ses_cli_report",
    layer: "tool.execute.before",
    command: "mycommand --parameter=evil",
    cwd: dir,
    verdict: {
      status: "denied",
      reasons: [{ code: "denied_by_guard", message: "matches deny guard" }],
      subcommands: [{ status: "denied", argv: ["mycommand", "--parameter=evil"], reasons: [{ code: "denied_by_guard", message: "matches deny guard" }] }],
    },
  });
  const live = run(["report", "--session=ses_cli_report", "--json", `--dir=${reportDir}`], dir);
  assert.equal(live.code, 0, live.out);
  assert.equal(JSON.parse(live.out).finalized, false);

  reporter.flushSession("ses_cli_report", { finalized: true });
  const text = run(["report", "--session=ses_cli_report", `--dir=${reportDir}`], dir);
  assert.equal(text.code, 0, text.out);
  assert.match(text.out, /session ses_cli_report blocked 1 command/);

  const missing = run(["report", "--session=ses_missing", `--dir=${reportDir}`], dir);
  assert.equal(missing.code, 1, missing.out);
});

test("cli why with a profile file", () => {
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-cli-"));
  const profilePath = join(dir, "profile.json");
  writeFileSync(profilePath, JSON.stringify({
    meta: { name: "ci" },
    command_policies: {
      commands: {
        mycommand: {
          from: {
            session: {
              sandbox: {},
              invocation_policy: {
                default: "deny",
                allow: [{ argv: { contains: ["--parameter=value1"] } }],
              },
            },
          },
        },
      },
    },
  }));
  const r = run(["why", `--profile=${profilePath}`, "--command=mycommand --parameter=evil"], dir);
  assert.equal(r.code, 1, r.out);
});

function httpProject() {
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-cli-http-"));
  writeFileSync(join(dir, "opencode.jsonc"), `{
    "permissions": [
      { "action": "webfetch", "resource": "*", "effect": "deny" },
      {
        "action": "webfetch",
        "resource": "https://api.example.com/v1/**",
        "effect": "allow"
        /* method: { GET: "allow", POST: "deny" } */
      }
    ]
  }`);
  const home = mkdtempSync(join(tmpdir(), "sub-sandbox-cli-http-home-"));
  return { dir, env: { HOME: home, XDG_CONFIG_HOME: join(home, ".config") } };
}

test("cli why-http checks method policies with why-style exit codes", () => {
  const { dir, env } = httpProject();
  const allowed = run(["why-http", "--method=GET", "--url=https://api.example.com/v1/items"], dir, env);
  assert.equal(allowed.code, 0, allowed.out);
  assert.match(allowed.out, /ALLOWED/);

  const denied = run(["why-http", "--method=POST", "--url=https://api.example.com/v1/items"], dir, env);
  assert.equal(denied.code, 1, denied.out);
  assert.match(denied.out, /DENIED/);
  assert.match(denied.out, /http_method_denied/);

  const unlisted = run(["why-http", "--method", "DELETE", "--url", "https://api.example.com/v1/items", "--json"], dir, env);
  assert.equal(unlisted.code, 1, unlisted.out);
  assert.equal(JSON.parse(unlisted.out.slice(unlisted.out.indexOf("{"))).reasons[0].code, "http_method_not_allowed");

  const unguarded = run(["why-http", "--method=GET", "--url=https://other.example.com/v1/items"], dir, env);
  assert.equal(unguarded.code, 0, unguarded.out);
  assert.match(unguarded.out, /ALLOWED \(unguarded\)/);

  const missing = run(["why-http", "--method=GET"], dir, env);
  assert.equal(missing.code, 2, missing.out);
  assert.match(missing.out, /usage:/);

  const badUrl = run(["why-http", "--method=GET", "--url=not a url"], dir, env);
  assert.equal(badUrl.code, 2, badUrl.out);
  const badMethod = run(["why-http", "--method=*", "--url=https://api.example.com/v1/items"], dir, env);
  assert.equal(badMethod.code, 2, badMethod.out);
});

test("cli export with --from-permissions=true includes endpoint_policy entries", () => {
  const { dir, env } = httpProject();
  const exp = run(["export", "--from-permissions=true"], dir, env);
  assert.equal(exp.code, 0, exp.out);
  const profile = JSON.parse(exp.out.slice(exp.out.indexOf("{")));
  assert.deepEqual(profile.network.allow_domain, [{
    domain: "api.example.com",
    endpoint_policy: {
      deny: [{ method: "POST", path: "/v1/**" }],
      allow: [{ method: "GET", path: "/v1/**" }],
      default: { decision: "deny" },
    },
  }]);

  const list = run(["guards", "--from-permissions=true"], dir, env);
  assert.equal(list.code, 0, list.out);
  assert.equal(JSON.parse(list.out).httpPolicies.length, 1);
});

test("cli export refuses a base profile with conflicting endpoint forms", () => {
  const { dir, env } = httpProject();
  const profilePath = join(dir, "base.json");
  writeFileSync(profilePath, JSON.stringify({
    meta: { name: "base" },
    network: {
      allow_domain: [{
        domain: "api.example.com",
        endpoints: [{ method: "GET", path: "/a" }],
        endpoint_policy: { allow: [{ method: "GET", path: "/b" }] },
      }],
    },
  }));
  const exp = run(["export", `--profile=${profilePath}`, "--from-permissions=true"], dir, env);
  assert.equal(exp.code, 2, exp.out);
  assert.match(exp.out, /export error:.*both endpoints and endpoint_policy/);
});

test("cli usage, help, config errors, and unknown subcommands use documented exit codes", () => {
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-cli-usage-"));
  const noArgs = run([], dir);
  assert.equal(noArgs.code, 2);
  assert.match(noArgs.out, /usage:/);

  const help = run(["--help"], dir);
  assert.equal(help.code, 0, help.out);
  assert.match(help.out, /sub-sandbox why/);

  const badConfig = run(["why", "--guard=*", "--command=echo"], dir);
  assert.equal(badConfig.code, 2, badConfig.out);
  assert.match(badConfig.out, /sub-sandbox:/);

  const noCommand = run(["why", "--guard=mycommand * --x=1"], dir);
  assert.equal(noCommand.code, 2, noCommand.out);
  assert.match(noCommand.out, /usage:/);

  const unknown = run(["bogus", "--guard=mycommand * --x=1"], dir);
  assert.equal(unknown.code, 2, unknown.out);
  assert.match(unknown.out, /unknown subcommand/);
});
