import { test } from "node:test";
import assert from "node:assert/strict";
import { buildGuard, compileExplicitGuard, compilePatternGuard, evaluateCommandString } from "../../src/guard.js";
import { exportNonoProfile, extensionToGuards, profileToGuards } from "../../src/nono.js";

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

test("export with httpPolicies emits the endpoint_policy network entry from the plan", () => {
  const httpPolicies = [{
    resource: "https://api.example.com/v1/**",
    domain: "api.example.com",
    path: "/v1/**",
    methods: { GET: "allow", POST: "deny" },
    source: "opencode.jsonc",
  }];
  const { profile, errors } = exportNonoProfile({
    guards: [compilePatternGuard("mycommand * --parameter=value1")],
    httpPolicies,
  });
  assert.deepEqual(errors, []);
  assert.deepEqual(profile.network.allow_domain, [{
    domain: "api.example.com",
    endpoint_policy: {
      deny: [{ method: "POST", path: "/v1/**" }],
      allow: [{ method: "GET", path: "/v1/**" }],
      default: { decision: "deny" },
    },
  }]);
  assert.equal(profile.command_policies.commands.mycommand.from.session.invocation_policy.default, "deny");
});

test("export without httpPolicies leaves network untouched", () => {
  const base = { network: { allow_domain: ["api.github.com"] } };
  const { profile, errors } = exportNonoProfile({ guards: [], baseProfile: base });
  assert.deepEqual(errors, []);
  assert.deepEqual(profile.network.allow_domain, ["api.github.com"]);
});

test("export reports base profile endpoint conflicts as errors", () => {
  const base = {
    network: {
      allow_domain: [{
        domain: "api.example.com",
        endpoints: [{ method: "GET", path: "/a" }],
        endpoint_policy: { allow: [{ method: "GET", path: "/b" }] },
      }],
    },
  };
  const httpPolicies = [{
    resource: "https://api.example.com/v1/**",
    domain: "api.example.com",
    path: "/v1/**",
    methods: { GET: "allow" },
    source: "opencode.jsonc",
  }];
  const { errors } = exportNonoProfile({ guards: [], baseProfile: base, httpPolicies });
  assert.ok(errors.some((e) => e.includes("both endpoints and endpoint_policy")));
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

test("glob-only guard export falls back to contains-any with an explanatory note", () => {
  const { profile, notes } = exportNonoProfile({ guards: [compilePatternGuard("tool --output=*")] });
  const policy = profile.command_policies.commands.tool.from.session.invocation_policy;
  assert.deepEqual(policy.allow[0].argv, { contains: [] });
  assert.ok(notes.some((n) => n.includes("glob argument tokens cannot be expressed")));
});

test("multi-run guard without a flag run exports the longest literal run", () => {
  const { profile, notes } = exportNonoGuardProfile("tool alpha * beta");
  const policy = profile.command_policies.commands.tool.from.session.invocation_policy;
  assert.deepEqual(policy.allow[0].argv, { contains: ["alpha"] });
  assert.ok(notes.some((n) => n.includes("beta") && n.includes("plugin-enforced only")));

  function exportNonoGuardProfile(pattern) {
    return exportNonoProfile({ guards: [compilePatternGuard(pattern)] });
  }
});

test("split-form mandatory flag synthesizes a deny for the equals form", () => {
  const { profile } = exportNonoProfile({ guards: [compilePatternGuard("tool * --parameter value1")] });
  const policy = profile.command_policies.commands.tool.from.session.invocation_policy;
  assert.ok(policy.deny.some((r) => JSON.stringify(r.argv) === JSON.stringify({ contains: ["--parameter=value1"] })));
});

test("deny tokens, deny flags, and deny sequences synthesize nono deny rules", () => {
  const guard = buildGuard({
    command: "tool",
    segments: [{ type: "any" }],
    sourcePattern: "tool *",
    denyTokens: ["--force", "--bad=*"],
    denyFlags: ["output"],
    denySequences: [{ tokens: ["run", "--force"] }],
  });
  const { profile, notes } = exportNonoProfile({ guards: [guard] });
  const policy = profile.command_policies.commands.tool.from.session.invocation_policy;
  const denyArgvs = policy.deny.map((r) => JSON.stringify(r.argv));
  assert.ok(denyArgvs.includes(JSON.stringify({ contains: ["--force"] })));
  assert.ok(denyArgvs.includes(JSON.stringify({ contains: ["--output"] })));
  assert.ok(denyArgvs.includes(JSON.stringify({ contains: ["run", "--force"] })));
  assert.ok(notes.some((n) => n.includes("deny token glob")));
  assert.ok(notes.some((n) => n.includes("cannot be enumerated by nono")));
});

test("pinned executable conflict with the base profile is noted and the guard pin wins", () => {
  const guard = compileExplicitGuard({ pattern: "tool *", executable: "/usr/bin/tool", sha256: "a".repeat(64) });
  const base = {
    command_policies: {
      commands: {
        tool: { executable: "/base/tool", from: { session: { sandbox: {} } } },
      },
    },
  };
  const { profile, notes } = exportNonoProfile({ guards: [guard], baseProfile: base });
  const entry = profile.command_policies.commands.tool;
  assert.ok(notes.some((n) => n.includes("base profile pins executable /base/tool")));
  assert.equal(entry.executable, "/usr/bin/tool");
  assert.equal(entry.sha256, "a".repeat(64));
});

test("profile import warns on non-session edges, approve rules, and unsupported matchers", () => {
  const profile = {
    command_policies: {
      commands: {
        tool: {
          from: {
            session: {
              invocation_policy: {
                default: "deny",
                allow: [{ argv: { prefix: ["list"] } }, { argv: { weird: ["x"] } }],
                deny: [{ reason: "no argv here" }],
                approve: [{ argv: { prefix: ["ask"] } }],
              },
            },
            git: { invocation_policy: { default: "deny", allow: [{ argv: { prefix: ["push"] } }] } },
          },
        },
        shorthand: { sandbox: { fs_read: ["."] } },
      },
    },
  };
  const { guards, warnings } = profileToGuards(profile, "test-profile");
  assert.ok(warnings.some((w) => w.includes('caller edge "git"')));
  assert.ok(warnings.some((w) => w.includes("approve rules")));
  assert.ok(warnings.some((w) => w.includes("rule skipped") && w.includes("unsupported argv matcher")));
  assert.equal(guards.length, 1, "only the valid session allow rule converts; shorthand contributes nothing");
  assert.equal(evaluateCommandString("tool list", guards, {}).status, "allowed");
});

test("profile import ignores deny rules whose argv matcher lists no tokens", () => {
  const profile = {
    command_policies: {
      commands: {
        tool: {
          from: {
            session: {
              invocation_policy: {
                default: "deny",
                allow: [{ argv: { prefix: ["list"] } }],
                deny: [{ argv: { contains: [] } }, { argv: {} }],
              },
            },
          },
        },
      },
    },
  };
  const { guards, warnings } = profileToGuards(profile, "test-profile");
  assert.deepEqual(warnings, []);
  assert.equal(guards.length, 1);
  assert.equal(evaluateCommandString("tool list --anything", guards, {}).status, "allowed");
});

test("extensionToGuards propagates non-configuration errors from guard entries", () => {
  const evil = {};
  Object.defineProperty(evil, "pattern", { get() { throw new Error("getter boom"); } });
  assert.throws(
    () => extensionToGuards({ "x-sub-sandbox": { guards: [evil] } }, "test-profile"),
    /getter boom/,
  );
});

test("extension guards accept explicit objects and warn on invalid entries", () => {
  const profile = {
    "x-sub-sandbox": {
      guards: [
        { pattern: "tool * --mode=a" },
        "* --bad=1",
      ],
    },
  };
  const { guards, warnings } = extensionToGuards(profile, "test-profile");
  assert.equal(guards.length, 1);
  assert.equal(guards[0].commandBase, "tool");
  assert.ok(warnings.some((w) => w.includes("invalid x-sub-sandbox guard")));
});
