// Architecture-level tests: one runtime context, one verdict/report path, and
// one host-neutral hook module shared by V1/V2 and the PATH alias runner.

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { registerShellHooks } from "../../src/hooks.js";
import { createRuntime, runtimeState } from "../../src/runtime.js";
import { applyVerdict, recordVerdict } from "../../src/verdict.js";

function tempDir(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

function options(overrides = {}) {
  return {
    guards: ["mycommand * --parameter=value1"],
    fromPermissions: false,
    sessionReport: { enabled: false },
    ...overrides,
  };
}

test("runtime is immutable, exposes only the runtime API, and keeps argv/string verdicts in parity", async () => {
  const cwd = tempDir("sub-sandbox-arch-runtime-");
  const runtime = createRuntime(options(), cwd);
  try {
    assert.deepEqual(
      Object.keys(runtime).sort(),
      ["deny", "dispose", "evaluateArgv", "evaluateCommand", "evaluateHttp", "injectShims"].sort(),
    );
    assert.equal(Object.isFrozen(runtime), true);
    assert.throws(() => { runtime.evaluateCommand = () => {}; }, TypeError);

    const cases = [
      { argv: ["mycommand", "--parameter=value1"], status: "allowed" },
      { argv: ["mycommand", "--parameter=evil"], status: "denied" },
      { argv: ["mycommand"], status: "denied" },
      { argv: ["other", "--x"], status: "unguarded" },
    ];
    for (const c of cases) {
      const command = runtime.evaluateCommand(c.argv.join(" "));
      const argv = runtime.evaluateArgv(c.argv[0], c.argv.slice(1));
      assert.equal(command.status, c.status, c.argv.join(" "));
      assert.equal(argv.status, c.status, c.argv.join(" "));
      assert.deepEqual(
        argv.reasons.map((r) => r.code),
        command.reasons.map((r) => r.code),
        c.argv.join(" "),
      );
    }

    const container = { env: { PATH: "/usr/bin:/bin" } };
    runtime.injectShims(container, "ses_runtime");
    const shims = runtimeState(runtime).shims;
    assert.equal(container.env.PATH, `${shims.dir}:/usr/bin:/bin`);
    assert.equal(container.env.SUB_SANDBOX_SESSION_ID, "ses_runtime");
  } finally {
    const rootDir = runtimeState(runtime).shims.rootDir;
    await runtime.dispose();
    assert.equal(existsSync(rootDir), false);
    rmSync(cwd, { recursive: true, force: true });
  }
});

test("hook handlers hand off to the generated shim with a minimal shared config", async () => {
  const cwd = tempDir("sub-sandbox-arch-handoff-");
  const runtime = createRuntime(options(), cwd);
  let permission;
  let tool;
  let shell;
  try {
    await registerShellHooks({
      runtime,
      beforePermission: (handler) => { permission = handler; },
      beforeTool: (handler) => { tool = handler; },
      beforeShell: (handler) => { shell = handler; },
    });
    assert.equal(typeof permission, "function");
    assert.equal(typeof tool, "function");
    assert.equal(typeof shell, "function");

    const shims = runtimeState(runtime).shims;
    const config = JSON.parse(readFileSync(shims.configPath, "utf8"));
    assert.deepEqual(Object.keys(config).sort(), ["cwd", "guards", "report", "shimDir", "unmatched"]);
    assert.equal("command" in config, false, "shim config does not derive command names");

    const wrapper = readFileSync(join(shims.dir, "mycommand"), "utf8");
    assert.match(wrapper, /^#!\/bin\/sh/);
    assert.match(wrapper, /exec .*bin\/shim\.js/);
    assert.ok(wrapper.includes(shims.configPath));
    assert.ok(wrapper.includes("mycommand"));
    assert.ok(wrapper.includes('"$@"'));

    const shellEvent = { command: "mycommand --parameter=value1", env: { PATH: "/usr/bin:/bin" } };
    shell(shellEvent);
    assert.equal(shellEvent.env.PATH, `${shims.dir}:/usr/bin:/bin`);
    assert.throws(
      () => shell({ command: "mycommand --parameter=evil", env: { PATH: "/usr/bin:/bin" } }),
      /\[sub-sandbox\] denied/,
    );
    assert.throws(
      () => tool({ tool: "shell", input: { command: "mycommand --parameter=evil" } }),
      /\[sub-sandbox\] denied/,
    );
    const permissionEvent = { action: "shell", resources: ["mycommand --parameter=evil"], effect: "allow" };
    permission(permissionEvent);
    assert.equal(permissionEvent.effect, "deny");
    assert.match(permissionEvent.message, /\[sub-sandbox\] denied/);
  } finally {
    await runtime.dispose();
    rmSync(cwd, { recursive: true, force: true });
  }
});

test("denial reporting is consistent across permission, tool, shell, and alias layers", async () => {
  const cwd = tempDir("sub-sandbox-arch-report-");
  const reportDir = join(cwd, "audit");
  const runtime = createRuntime(options({
    sessionReport: { enabled: true, dir: reportDir, emit: "file" },
  }), cwd);
  let permission;
  let tool;
  let shell;
  try {
    await registerShellHooks({
      runtime,
      beforePermission: (handler) => { permission = handler; },
      beforeTool: (handler) => { tool = handler; },
      beforeShell: (handler) => { shell = handler; },
    });

    const sessionID = "ses_arch_layers";
    const command = "mycommand --parameter=evil";
    const permissionEvent = { action: "shell", resources: [command], effect: "allow", sessionID };
    permission(permissionEvent);
    assert.equal(permissionEvent.effect, "deny");
    assert.throws(() => tool({ tool: "shell", sessionID, input: { command } }), /\[sub-sandbox\] denied/);
    assert.throws(() => shell({ command, sessionID, env: { PATH: "/usr/bin:/bin" } }), /\[sub-sandbox\] denied/);

    const shimConfig = JSON.parse(readFileSync(runtimeState(runtime).shims.configPath, "utf8"));
    const aliasError = applyVerdict(runtime.evaluateArgv("mycommand", ["--parameter=evil"]), {
      sessionID,
      layer: "alias",
      command: "mycommand",
      commandName: "mycommand",
      argv: ["mycommand", "--parameter=evil"],
      cwd,
      report: shimConfig.report,
    });
    assert.ok(aliasError);
    assert.match(aliasError.message, /\[sub-sandbox\] denied \(pattern_mismatch\)/);

    const events = readFileSync(join(reportDir, sessionID, "audit-events.ndjson"), "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
    assert.deepEqual(events.map((event) => event.layer), [
      "permission.evaluate",
      "tool.execute.before",
      "shell.create.before",
      "alias",
    ]);
    for (const event of events) {
      assert.equal(event.commandName, "mycommand");
      assert.equal(event.reasonCode, "pattern_mismatch");
      assert.equal(event.reason, events[0].reason);
      assert.equal(event.sessionID, sessionID);
      assert.equal(event.cwd, cwd);
    }
    assert.equal(events[3].command, "mycommand");
    assert.deepEqual(events[3].argv, ["mycommand", "--parameter=evil"]);
  } finally {
    await runtime.dispose();
    rmSync(cwd, { recursive: true, force: true });
  }
});

test("misconfiguration fails closed for string evaluation, argv evaluation, and hooks", async () => {
  const cwd = tempDir("sub-sandbox-arch-broken-");
  const originalError = console.error;
  console.error = () => {};
  let runtime;
  try {
    runtime = createRuntime(options({ profile: join(cwd, "missing-profile.json") }), cwd);
    const command = runtime.evaluateCommand("ls");
    assert.equal(command.status, "denied");
    assert.ok(command.reasons.some((r) => r.code === "misconfigured"));
    const argv = runtime.evaluateArgv("ls", ["-la"]);
    assert.equal(argv.status, "denied");
    assert.ok(argv.reasons.some((r) => r.code === "misconfigured"));
    assert.deepEqual(argv.argv, ["ls", "-la"]);
    const http = runtime.evaluateHttp("GET", "https://api.example.com/v1/items");
    assert.equal(http.status, "denied");
    assert.ok(http.reasons.some((r) => r.code === "misconfigured"));

    let shell;
    await registerShellHooks({
      runtime,
      beforeShell: (handler) => { shell = handler; },
    });
    assert.throws(
      () => shell({ command: "ls", env: { PATH: "/usr/bin:/bin" } }),
      /misconfigured/,
    );
  } finally {
    console.error = originalError;
    if (runtime) await runtime.dispose();
    rmSync(cwd, { recursive: true, force: true });
  }
});

test("recordVerdict swallows reporter failures and returns null", () => {
  const verdict = { status: "denied", reasons: [{ code: "denied_by_guard", message: "no" }], subcommands: [] };
  const result = recordVerdict(verdict, {
    reporter: { recordDenial: () => { throw new Error("report store exploded"); } },
    sessionID: "ses_throws",
    layer: "tool.execute.before",
    command: "mycommand --parameter=evil",
  });
  assert.equal(result, null);
  assert.equal(recordVerdict({ status: "allowed", reasons: [], subcommands: [] }, {}), null);
});

test("hook registration failures log and still return the handlers", async () => {
  const cwd = tempDir("sub-sandbox-arch-regfail-");
  const runtime = createRuntime(options(), cwd);
  const originalError = console.error;
  const logged = [];
  console.error = (...args) => logged.push(args.join(" "));
  try {
    let shell;
    const handlers = await registerShellHooks({
      runtime,
      beforePermission: () => { throw new Error("permission registry down"); },
      beforeShell: (handler) => { shell = handler; },
    });
    assert.equal(typeof shell, "function");
    assert.equal(typeof handlers.tool, "function");
    assert.ok(logged.some((line) => line.includes("could not register permission hook")));
  } finally {
    console.error = originalError;
    await runtime.dispose();
    rmSync(cwd, { recursive: true, force: true });
  }
});
