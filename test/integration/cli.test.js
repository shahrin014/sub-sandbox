import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const bin = resolve("bin/sub-sandbox.js");

function run(args, cwd) {
  try {
    const out = execFileSync(process.execPath, [bin, ...args], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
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
