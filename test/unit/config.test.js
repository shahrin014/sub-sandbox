import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadGuardConfig } from "../../src/config.js";
import { evaluateCommandString } from "../../src/guard.js";

function tempProject() {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-cfg-"));
  const home = join(root, "home");
  mkdirSync(join(home, ".config", "opencode"), { recursive: true });
  const project = join(root, "project");
  mkdirSync(project, { recursive: true });
  return { root, home, project, env: { HOME: home, XDG_CONFIG_HOME: join(home, ".config"), PATH: process.env.PATH } };
}

test("options.guards patterns compile to guards", () => {
  const loaded = loadGuardConfig({ options: { guards: ["mycommand * --parameter=value1"], fromPermissions: false }, cwd: "/tmp" });
  assert.equal(loaded.errors.length, 0);
  assert.equal(loaded.guards.length, 1);
  assert.equal(evaluateCommandString("mycommand --parameter=evil", loaded.guards, {}).status, "denied");
});

test("invalid explicit guard is a load error (fail closed upstream)", () => {
  const loaded = loadGuardConfig({ options: { guards: ["* --x=1"], fromPermissions: false }, cwd: "/tmp" });
  assert.ok(loaded.errors.length > 0);
});

test("fromPermissions tightens V2 shell allow rules and ignores deny/ask/wildcards", () => {
  const { project, env } = tempProject();
  writeFileSync(join(project, "opencode.jsonc"), `{
    // tighten this allow into a guard
    "permissions": [
      { "action": "shell", "resource": "mycommand * --parameter=value1", "effect": "allow" },
      { "action": "shell", "resource": "git status *", "effect": "allow" },
      { "action": "shell", "resource": "git push *", "effect": "deny" },
      { "action": "shell", "resource": "*", "effect": "allow" },
    ]
  }`);
  const loaded = loadGuardConfig({ options: {}, cwd: project, env });
  assert.equal(loaded.errors.length, 0);
  const patterns = loaded.guards.map((g) => g.sourcePattern);
  assert.ok(patterns.includes("mycommand * --parameter=value1"));
  assert.ok(patterns.includes("git status *"));
  // Deny rules compile to deny guards (no allow guard for git push).
  assert.ok(!loaded.guards.some((g) => g.sourcePattern?.includes("git push") && g.effect !== "deny"));
  assert.ok(loaded.guards.some((g) => g.sourcePattern?.includes("git push") && g.effect === "deny"));
  assert.ok(loaded.warnings.some((w) => w.includes('has no literal command head')));
  // the tightened guard denies what the loose glob would have allowed
  assert.equal(evaluateCommandString("mycommand --parameter=value1 --parameter=evil", loaded.guards, { cwd: project }).status, "denied");
});

test("fromPermissions supports the V1 permission.bash map form", () => {
  const { project, env } = tempProject();
  writeFileSync(join(project, "opencode.json"), JSON.stringify({
    permission: { bash: { "mycommand * --parameter=value1": "allow", "rm *": "deny" } },
  }));
  const loaded = loadGuardConfig({ options: {}, cwd: project, env });
  assert.ok(loaded.guards.some((g) => g.sourcePattern === "mycommand * --parameter=value1"));
});

test("fromPermissions honors OPENCODE_CONFIG_DIR over XDG and HOME", () => {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-cfg-explicit-"));
  const configDir = join(root, "shared", "opencode");
  const xdgHome = join(root, "xdg");
  const home = join(root, "home");
  mkdirSync(configDir, { recursive: true });
  mkdirSync(join(xdgHome, "opencode"), { recursive: true });
  mkdirSync(join(home, ".config", "opencode"), { recursive: true });
  writeFileSync(join(configDir, "opencode.json"), JSON.stringify({
    permissions: [{ action: "shell", resource: "mycommand * --parameter=value1", effect: "allow" }],
  }));
  writeFileSync(join(xdgHome, "opencode", "opencode.json"), JSON.stringify({
    permissions: [{ action: "shell", resource: "othercmd * --flag=x", effect: "allow" }],
  }));
  const project = join(root, "project");
  mkdirSync(project, { recursive: true });
  const loaded = loadGuardConfig({
    options: {},
    cwd: project,
    env: {
      OPENCODE_CONFIG_DIR: configDir,
      XDG_CONFIG_HOME: xdgHome,
      HOME: home,
      PATH: process.env.PATH,
    },
  });
  const patterns = loaded.guards.map((g) => g.sourcePattern);
  assert.ok(patterns.includes("mycommand * --parameter=value1"));
  assert.ok(!patterns.includes("othercmd * --flag=x"));
});

test("profile file: nono command_policies + x-sub-sandbox guards + unmatched", () => {
  const { project } = tempProject();
  const profilePath = join(project, "profile.json");
  writeFileSync(profilePath, JSON.stringify({
    extends: "default",
    meta: { name: "ci" },
    "x-sub-sandbox": { unmatched: "deny", guards: ["mycommand * --parameter=value1"] },
    command_policies: {
      commands: {
        gh: {
          from: {
            session: {
              sandbox: {},
              invocation_policy: {
                default: "deny",
                allow: [{ argv: { prefix: ["issue", "list"] } }],
              },
            },
          },
        },
      },
    },
  }));
  const loaded = loadGuardConfig({ options: { profile: profilePath, fromPermissions: false }, cwd: project });
  assert.equal(loaded.errors.length, 0);
  assert.equal(loaded.unmatched, "deny");
  assert.ok(loaded.guards.some((g) => g.commandBase === "mycommand"));
  assert.ok(loaded.guards.some((g) => g.commandBase === "gh"));
  assert.equal(evaluateCommandString("ls", loaded.guards, { unmatched: loaded.unmatched }).status, "denied");
});

test("fromPermissions compiles inside-object and leading webfetch method annotations", () => {
  const { project, env } = tempProject();
  writeFileSync(join(project, "opencode.jsonc"), `{
    "permissions": [
      { "action": "webfetch", "resource": "*", "effect": "deny" },
      {
        "action": "webfetch",
        "resource": "https://api.example.com/v1/**",
        "effect": "allow"
        /* method: { GET: "allow", POST: "deny" } */
      },
      /* method: { PUT: "allow" } */
      {
        "action": "webfetch",
        "resource": "https://api.example.com/v2/*",
        "effect": "allow"
      }
    ]
  }`);
  const loaded = loadGuardConfig({ options: {}, cwd: project, env });
  assert.deepEqual(loaded.errors, []);
  assert.equal(loaded.httpPolicies.length, 2);
  const [first, second] = loaded.httpPolicies;
  assert.equal(first.domain, "api.example.com");
  assert.equal(first.path, "/v1/**");
  assert.deepEqual(first.methods, { GET: "allow", POST: "deny" });
  assert.equal(second.path, "/v2/*");
  assert.deepEqual(second.methods, { PUT: "allow" });
});

test("fromPermissions extracts annotations from per-agent permissions", () => {
  const { project, env } = tempProject();
  writeFileSync(join(project, "opencode.jsonc"), `{
    "agents": {
      "researcher": {
        "permissions": [
          { "action": "webfetch", "resource": "https://api.example.com/v1/**", "effect": "allow" /* method: { GET: "allow" } */ }
        ]
      }
    }
  }`);
  const loaded = loadGuardConfig({ options: {}, cwd: project, env });
  assert.deepEqual(loaded.errors, []);
  assert.equal(loaded.httpPolicies.length, 1);
});

test("method annotation errors fail closed as load errors", () => {
  const cases = [
    // orphaned: annotation before a closing bracket
    `{ "permissions": [ { "action": "webfetch", "resource": "https://api.example.com/v1/**", "effect": "allow" } /* method: { GET: "allow" } */ ] }`,
    // attached outside the permissions array
    `{ "plugins": [ /* method: { GET: "allow" } */ { "package": "x" } ] }`,
    // duplicate annotations on one object
    `{ "permissions": [ { "action": "webfetch", "resource": "https://api.example.com/v1/**", "effect": "allow" /* method: { GET: "allow" } */ /* method: { POST: "allow" } */ } ] }`,
    // non-webfetch action
    `{ "permissions": [ { "action": "shell", "resource": "curl *", "effect": "allow" /* method: { GET: "allow" } */ } ] }`,
    // deny effect grants nothing to restrict
    `{ "permissions": [ { "action": "webfetch", "resource": "https://api.example.com/v1/**", "effect": "deny" /* method: { GET: "allow" } */ } ] }`,
    // wildcard resource is not a URL
    `{ "permissions": [ { "action": "webfetch", "resource": "*", "effect": "allow" /* method: { GET: "allow" } */ } ] }`,
    // malformed map value
    `{ "permissions": [ { "action": "webfetch", "resource": "https://api.example.com/v1/**", "effect": "allow" /* method: { GET: "maybe" } */ } ] }`,
    // unsupported URL form (port)
    `{ "permissions": [ { "action": "webfetch", "resource": "https://api.example.com:8443/v1/**", "effect": "allow" /* method: { GET: "allow" } */ } ] }`,
  ];
  for (const text of cases) {
    const { project, env } = tempProject();
    writeFileSync(join(project, "opencode.jsonc"), text);
    const loaded = loadGuardConfig({ options: {}, cwd: project, env });
    assert.ok(loaded.errors.length > 0, text);
    assert.equal(loaded.httpPolicies.length, 0, text);
  }
});

test("conflicting method decisions for one URL across objects are a load error", () => {
  const { project, env } = tempProject();
  writeFileSync(join(project, "opencode.jsonc"), `{
    "permissions": [
      { "action": "webfetch", "resource": "https://api.example.com/v1/**", "effect": "allow" /* method: { GET: "allow" } */ },
      { "action": "webfetch", "resource": "https://api.example.com/v1/**", "effect": "allow" /* method: { GET: "deny" } */ }
    ]
  }`);
  const loaded = loadGuardConfig({ options: {}, cwd: project, env });
  assert.ok(loaded.errors.some((e) => e.includes("conflicting HTTP method policies")));
});

test("ordinary comments and method prose are not annotations", () => {
  const { project, env } = tempProject();
  writeFileSync(join(project, "opencode.jsonc"), `{
    // method: ordinary line comments stay ordinary
    "permissions": [
      { "action": "shell", "resource": "git status *", "effect": "allow" /* method: see docs for shells */ }
    ]
  }`);
  const loaded = loadGuardConfig({ options: {}, cwd: project, env });
  assert.deepEqual(loaded.errors, []);
  assert.equal(loaded.httpPolicies.length, 0);
});

test("fromPermissions: false loads no HTTP policies", () => {
  const { project, env } = tempProject();
  writeFileSync(join(project, "opencode.jsonc"), `{
    "permissions": [
      { "action": "webfetch", "resource": "https://api.example.com/v1/**", "effect": "allow" /* method: { GET: "allow" } */ }
    ]
  }`);
  const loaded = loadGuardConfig({ options: { fromPermissions: false }, cwd: project, env });
  assert.deepEqual(loaded.errors, []);
  assert.equal(loaded.httpPolicies.length, 0);
});

test("missing profile file is a load error", () => {
  const loaded = loadGuardConfig({ options: { profile: "/nonexistent/nope.json", fromPermissions: false }, cwd: "/tmp" });
  assert.ok(loaded.errors.length > 0);
});

test("programmer errors in plugin option guards propagate instead of becoming load errors", () => {
  const evil = {};
  Object.defineProperty(evil, "pattern", { get() { throw new Error("getter boom"); } });
  assert.throws(
    () => loadGuardConfig({ options: { guards: [evil], fromPermissions: false }, cwd: "/tmp" }),
    /getter boom/,
  );
});

test("invalid unmatched mode is a load error and falls back to allow", () => {
  const loaded = loadGuardConfig({ options: { unmatched: "sometimes", fromPermissions: false }, cwd: "/tmp" });
  assert.ok(loaded.errors.some((e) => e.includes("invalid unmatched mode")));
  assert.equal(loaded.unmatched, "allow");
});

test("permission patterns that fail tokenizing or compiling are warnings, not guards", () => {
  const { project, env } = tempProject();
  writeFileSync(join(project, "opencode.jsonc"), `{
    "permissions": [
      { "action": "shell", "resource": "mycommand 'unterminated *", "effect": "allow" },
      { "action": "shell", "resource": "tool * --parameter=value1 * --parameter=value2", "effect": "allow" },
      { "action": "shell", "resource": "git status *", "effect": "allow" }
    ]
  }`);
  const loaded = loadGuardConfig({ options: {}, cwd: project, env });
  assert.deepEqual(loaded.errors, []);
  assert.ok(loaded.warnings.some((w) => w.includes("skipped") && w.includes("unterminated")));
  assert.ok(loaded.warnings.some((w) => w.includes("skipped") && w.includes("conflicting required values")));
  assert.deepEqual(loaded.guards.map((g) => g.sourcePattern), ["git status *"]);
});
