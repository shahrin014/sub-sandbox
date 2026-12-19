import { test } from "node:test";
import assert from "node:assert/strict";
import { compilePatternGuard, evaluateCommandString } from "../../src/guard.js";
import { exportNonoProfile, profileToGuards } from "../../src/nono.js";

test("canonical example exports to nono contains with mandatory value", () => {
  const { profile, notes } = exportNonoProfile({
    guards: [compilePatternGuard("mycommand * --parameter=value1")],
  });
  const policy = profile.command_policies.commands.mycommand.from.session.invocation_policy;
  assert.equal(policy.default, "deny");
  assert.deepEqual(policy.allow[0].argv, { contains: ["--parameter=value1"] });
  // split form of the mandatory flag is denied by nono too
  assert.ok(policy.deny.some((r) => JSON.stringify(r.argv) === JSON.stringify({ contains: ["--parameter"] })));
  assert.ok(notes.some((n) => n.includes("contains matches anywhere")));
});

test("prefix and exact patterns export to prefix and exact matchers", () => {
  const { profile } = exportNonoProfile({
    guards: [
      compilePatternGuard("gh issue list *"),
      compilePatternGuard("toolbox --version"),
    ],
  });
  const cmds = profile.command_policies.commands;
  assert.deepEqual(cmds.gh.from.session.invocation_policy.allow[0].argv, { prefix: ["issue", "list"] });
  assert.deepEqual(cmds.toolbox.from.session.invocation_policy.allow[0].argv, { exact: ["--version"] });
});

test("base profile fields pass through; x-sub-sandbox is stripped", () => {
  const base = {
    extends: "default",
    meta: { name: "ci-agent", description: "CI" },
    workdir: { access: "readwrite" },
    "x-sub-sandbox": { guards: ["mycommand * --parameter=value1"] },
  };
  const { profile } = exportNonoProfile({ guards: [compilePatternGuard("mycommand * --parameter=value1")], baseProfile: base });
  assert.equal(profile.extends, "default");
  assert.equal(profile.meta.name, "ci-agent");
  assert.equal(profile.workdir.access, "readwrite");
  assert.equal("x-sub-sandbox" in profile, false);
});

test("multi-run guard export notes the parts nono cannot express", () => {
  const { profile, notes } = exportNonoProfile({
    guards: [compilePatternGuard("mycommand * --mode=a * --parameter=value1")],
  });
  const policy = profile.command_policies.commands.mycommand.from.session.invocation_policy;
  assert.deepEqual(policy.allow[0].argv, { contains: ["--mode=a"] });
  assert.ok(notes.some((n) => n.includes("--parameter=value1") && n.includes("plugin-enforced only")));
});

test("profile -> guards round trip enforces nono-authored policies", () => {
  const profile = {
    meta: { name: "p" },
    command_policies: {
      commands: {
        mycommand: {
          from: {
            session: {
              sandbox: {},
              invocation_policy: {
                default: "deny",
                allow: [{ argv: { contains: ["--parameter=value1"] } }],
                deny: [{ argv: { contains: ["--force"] } }],
              },
            },
          },
        },
      },
    },
  };
  const { guards, warnings } = profileToGuards(profile, "test-profile");
  assert.equal(warnings.length, 0);
  assert.equal(guards.length, 1);
  assert.equal(evaluateCommandString("mycommand --parameter=value1", guards, {}).status, "allowed");
  assert.equal(evaluateCommandString("mycommand --parameter=evil", guards, {}).status, "denied");
  assert.equal(evaluateCommandString("mycommand --force --parameter=value1", guards, {}).status, "denied");
});

test("profile -> guards converts default-allow deny rules and warns on redundant allow rules", () => {
  const profile = {
    meta: { name: "p" },
    command_policies: {
      commands: {
        mycommand: {
          from: {
            session: {
              invocation_policy: {
                default: "allow",
                allow: [{ argv: { contains: ["--parameter=value1"] } }],
                deny: [{ argv: { contains: ["--force"] } }],
              },
            },
          },
        },
        blocked: {
          from: {
            session: {
              invocation_policy: {
                default: "allow",
                deny: [{ reason: "deny all arguments" }],
              },
            },
          },
        },
      },
    },
  };
  const { guards, warnings } = profileToGuards(profile, "test-profile");
  assert.ok(warnings.some((w) => w.includes("default allow") && w.includes("allow rules are redundant")));
  assert.ok(warnings.some((w) => w.includes("deny rule without an argv matcher")));
  assert.equal(guards.length, 2);
  assert.ok(guards.every((g) => g.effect === "deny"));
  assert.equal(evaluateCommandString("mycommand --force", guards, {}).status, "denied");
  assert.equal(evaluateCommandString("mycommand --parameter=value1", guards, {}).status, "unguarded");
  assert.equal(evaluateCommandString("blocked --anything", guards, {}).status, "denied");
});

test("exported profile conforms to the nono invocation policy shape", () => {
  const { profile } = exportNonoProfile({
    guards: [
      compilePatternGuard("mycommand * --parameter=value1"),
      compilePatternGuard("gh issue *"),
      compilePatternGuard("bare *"),
    ],
  });
  for (const [name, def] of Object.entries(profile.command_policies.commands)) {
    const policy = def.from.session.invocation_policy;
    assert.equal(policy.default, "deny", name);
    for (const rule of [...policy.allow, ...policy.deny]) {
      const keys = Object.keys(rule.argv ?? {});
      assert.ok(keys.every((k) => ["exact", "prefix", "contains"].includes(k)), `${name}: ${keys}`);
      assert.equal(keys.length, 1, `${name}: exactly one matcher`);
    }
  }
});
