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
