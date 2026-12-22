// Alias/shim unit tests: the same guard/why engine applied to a final
// argv (what a PATH alias receives), and generation of the alias wrappers.
// Executing the wrappers is covered in test/integration/shims.test.js.

import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadPermissions } from "../scenarios/helpers.js";
import { compileExplicitGuard, evaluateArgv, evaluateCommandString, formatWhy } from "../../src/guard.js";
import { materializeShims, prependShimToPath, resolveRuntimePath } from "../../src/shims.js";

test("evaluateArgv: explicit deny rule denies that argv, blanket-allow passes the rest", () => {
  const cwd = mkdtempSync(join(tmpdir(), "sub-sandbox-shim-unit-"));
  const { loaded } = loadPermissions([
    { action: "shell", resource: "*", effect: "allow" },
    { action: "shell", resource: "mycommand * --parameter=value1", effect: "deny" },
  ], "shim-deny");
  const denied = evaluateArgv("mycommand", ["--parameter=value1"], loaded.guards, { cwd });
  assert.equal(denied.status, "denied");
  assert.ok(denied.reasons.some((r) => r.code === "denied_by_guard"));
  const allowed = evaluateArgv("mycommand", ["--parameter=value2"], loaded.guards, { cwd });
  assert.equal(allowed.status, "unguarded");
  // why agrees on the same policy
  assert.match(formatWhy("mycommand --parameter=value1", evaluateCommandString("mycommand --parameter=value1", loaded.guards, { cwd })), /DENIED/);
});

test("evaluateArgv: allow rule denies wrong value and permits the mandatory value", () => {
  const cwd = mkdtempSync(join(tmpdir(), "sub-sandbox-shim-unit-"));
  const { loaded } = loadPermissions([
    { action: "shell", resource: "mycommand * --parameter=value1", effect: "allow" },
  ], "shim-allow");
  assert.equal(evaluateArgv("mycommand", ["--parameter=value1"], loaded.guards, { cwd }).status, "allowed");
  assert.equal(evaluateArgv("mycommand", ["--parameter=evil"], loaded.guards, { cwd }).status, "denied");
  assert.equal(evaluateArgv("mycommand", [], loaded.guards, { cwd }).status, "denied");
});

test("evaluateArgv: pinned executable check resolves through the real binary", () => {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-shim-unit-"));
  const exe = join(root, "mycommand");
  writeFileSync(exe, "#!/bin/sh\nexit 0\n");
  const other = join(root, "other");
  writeFileSync(other, "#!/bin/sh\nexit 0\n");
  const guards = [compileExplicitGuard({ pattern: "mycommand * --parameter=value1", executable: exe })];
  const allowed = evaluateArgv("mycommand", ["--parameter=value1"], guards, {
    cwd: root,
    resolveExecutable: () => ({ path: exe, exists: true }),
  });
  assert.equal(allowed.status, "allowed");
  const mismatched = evaluateArgv("mycommand", ["--parameter=value1"], guards, {
    cwd: root,
    resolveExecutable: () => ({ path: other, exists: true }),
  });
  assert.equal(mismatched.status, "denied");
  assert.ok(mismatched.reasons.some((r) => r.code === "executable_mismatch"));
});

test("direct command strings and shim argv share identical guard decisions", () => {
  const cwd = mkdtempSync(join(tmpdir(), "sub-sandbox-shim-parity-"));
  const { loaded } = loadPermissions([
    { action: "shell", resource: "mycommand * --parameter=value1", effect: "allow" },
    { action: "shell", resource: "mycommand * --parameter=forbidden", effect: "deny" },
  ], "shim-parity");
  const cases = [
    { argv: ["mycommand", "--parameter=value1"], unmatched: "allow", status: "allowed" },
    { argv: ["mycommand", "--parameter=evil"], unmatched: "allow", status: "denied" },
    { argv: ["mycommand", "--parameter=forbidden"], unmatched: "allow", status: "denied" },
    { argv: ["other", "--x"], unmatched: "allow", status: "unguarded" },
    { argv: ["mycommand", "--parameter=value1"], unmatched: "deny", status: "allowed" },
    { argv: ["other", "--x"], unmatched: "deny", status: "denied" },
  ];
  for (const c of cases) {
    const direct = evaluateCommandString(c.argv.join(" "), loaded.guards, { cwd, unmatched: c.unmatched });
    const shim = evaluateArgv(c.argv[0], c.argv.slice(1), loaded.guards, { cwd, unmatched: c.unmatched });
    assert.equal(direct.status, c.status, c.argv.join(" "));
    assert.equal(shim.status, c.status, c.argv.join(" "));
    assert.deepEqual(
      shim.reasons.map((r) => r.code),
      direct.reasons.map((r) => r.code),
      c.argv.join(" "),
    );
  }
});

test("resolveRuntimePath: Node, plain Bun, and compiled Bun executables", () => {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-runtime-"));
  const nodePath = join(root, "node");
  writeFileSync(nodePath, "#!/bin/sh\nexit 0\n");
  chmodSync(nodePath, 0o755);
  try {
    assert.equal(
      resolveRuntimePath({ PATH: "" }, { execPath: "/opt/node", versions: { node: "22.0.0" }, argv: ["/opt/node"], bun: undefined }),
      "/opt/node",
    );
    assert.equal(
      resolveRuntimePath({ PATH: "" }, { execPath: "/usr/bin/bun", versions: { bun: "1.4.0" }, argv: ["/usr/bin/bun", "script.js"], bun: { main: "/app/script.js" } }),
      "/usr/bin/bun",
    );
    assert.equal(
      resolveRuntimePath(
        { PATH: root },
        {
          execPath: "/usr/local/bin/opencode",
          versions: { bun: "1.4.0", node: "26.0.0" },
          argv: ["/usr/local/bin/opencode", "/$bunfs/root/cli.js"],
          bun: { main: "/$bunfs/root/cli.js", isStandaloneExecutable: true },
        },
      ),
      nodePath,
    );
    assert.equal(
      resolveRuntimePath(
        { PATH: "" },
        {
          execPath: "/usr/local/bin/opencode",
          versions: { bun: "1.4.0", node: "26.0.0" },
          argv: ["/usr/local/bin/opencode", "/$bunfs/root/cli.js"],
          bun: { main: "/$bunfs/root/cli.js", isStandaloneExecutable: true },
        },
      ),
      "node",
    );
    const bunNotExecutable = join(root, "bun");
    writeFileSync(bunNotExecutable, "not a binary\n");
    chmodSync(bunNotExecutable, 0o644);
    assert.equal(
      resolveRuntimePath(
        { PATH: root },
        { execPath: "", versions: { bun: "1.4.0" }, argv: ["bun", "script.js"], bun: { main: "/app/script.js" } },
      ),
      nodePath,
      "a non-executable bun candidate is skipped in favor of node on PATH",
    );
    assert.equal(
      resolveRuntimePath(
        { PATH: "" },
        { execPath: "", versions: { bun: "1.4.0" }, argv: ["bun", "script.js"], bun: { main: "/app/script.js" } },
      ),
      "bun",
      "plain bun without an executable or PATH candidate falls back to the bun name",
    );
    assert.equal(
      resolveRuntimePath(
        { PATH: join(root, "does-not-exist") },
        {
          execPath: "/usr/local/bin/opencode",
          versions: { bun: "1.4.0", node: "26.0.0" },
          argv: ["/usr/local/bin/opencode", "/$bunfs/root/cli.js"],
          bun: { main: "/$bunfs/root/cli.js", isStandaloneExecutable: true },
        },
      ),
      "node",
      "compiled bun with no candidate on PATH falls back to the node name after exhausting the search",
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("materializeShims with no guarded commands returns a null dir and a no-op cleanup", () => {
  const shims = materializeShims({ guards: [] });
  assert.equal(shims.dir, null);
  assert.equal(shims.rootDir, null);
  assert.deepEqual(shims.commandNames, []);
  assert.doesNotThrow(() => shims.cleanup());
});

test("materializeShims creates one executable alias per guarded command and a shared config", () => {
  const cwd = mkdtempSync(join(tmpdir(), "sub-sandbox-shim-unit-"));
  const { loaded } = loadPermissions([
    { action: "shell", resource: "mycommand * --parameter=value1", effect: "allow" },
    { action: "shell", resource: "othercmd * --flag=x", effect: "allow" },
  ], "shim-materialize");
  const shims = materializeShims({ guards: loaded.guards, unmatched: loaded.unmatched, cwd });
  try {
    assert.deepEqual(shims.commandNames.sort(), ["mycommand", "othercmd"]);
    assert.ok(existsSync(shims.configPath));
    for (const name of shims.commandNames) {
      const wrapper = join(shims.dir, name);
      assert.ok(existsSync(wrapper), `wrapper for ${name}`);
      assert.ok((statSync(wrapper).mode & 0o111) !== 0, "wrapper is executable");
    }
    assert.equal(prependShimToPath("/usr/bin:/bin", shims.dir), `${shims.dir}:/usr/bin:/bin`);
    assert.equal(prependShimToPath(`${shims.dir}:/usr/bin`, shims.dir), `${shims.dir}:/usr/bin`, "no duplicate shim dir");
  } finally {
    shims.cleanup();
    assert.equal(existsSync(shims.rootDir), false);
  }
});
