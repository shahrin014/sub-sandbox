import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import plugin from "../../src/index.js";

function fakeCtx(overrides = {}) {
  const handlers = { permission: null, toolBefore: null, shellCreate: null, tools: new Map() };
  const ctx = {
    location: { directory: "/tmp" },
    options: { guards: ["mycommand * --parameter=value1"], fromPermissions: false, sessionReport: { enabled: false } },
    permission: {
      hook: async (_name, cb) => { handlers.permission = cb; return { dispose: async () => {} }; },
    },
    shell: {
      hook: async (_name, cb) => { handlers.shellCreate = cb; return { dispose: async () => {} }; },
    },
    tool: {
      hook: async (_name, cb) => { handlers.toolBefore = cb; return { dispose: async () => {} }; },
      transform: async (cb) => {
        cb({ add: (def) => handlers.tools.set(def.name, def) });
        return { dispose: async () => {} };
      },
    },
    ...overrides,
  };
  return { ctx, handlers };
}

test("plugin registers permission hook, tool hook, and read-only tools", async () => {
  const { ctx, handlers } = await (async () => { const f = fakeCtx(); await plugin.setup(f.ctx); return f; })();
  assert.equal(typeof handlers.permission, "function");
  assert.equal(typeof handlers.toolBefore, "function");
  assert.ok(handlers.tools.has("sub_sandbox_why"));
  assert.ok(handlers.tools.has("sub_sandbox_export_nono"));
  assert.ok(handlers.tools.has("sub_sandbox_guards"));
});

test("permission.evaluate denies guard violations and leaves good commands alone", async () => {
  const { ctx, handlers } = fakeCtx();
  await plugin.setup(ctx);

  const bad = { action: "shell", resources: ["mycommand --parameter=evil"], effect: "allow" };
  await handlers.permission(bad);
  assert.equal(bad.effect, "deny");
  assert.match(bad.message, /sub-sandbox/);

  const good = { action: "shell", resources: ["mycommand --parameter=value1"], effect: "allow" };
  await handlers.permission(good);
  assert.equal(good.effect, "allow");

  const other = { action: "read", resources: ["mycommand --parameter=evil"], effect: "allow" };
  await handlers.permission(other);
  assert.equal(other.effect, "allow");
});

test("tool.execute.before throws on guard violation (second layer)", async () => {
  const { ctx, handlers } = fakeCtx();
  await plugin.setup(ctx);
  assert.throws(
    () => handlers.toolBefore({ tool: "shell", input: { command: "mycommand --parameter=evil" } }),
    /sub-sandbox/,
  );
  handlers.toolBefore({ tool: "shell", input: { command: "mycommand --parameter=value1" } });
  handlers.toolBefore({ tool: "read", input: { command: "mycommand --parameter=evil" } });
});

test("shell.create.before throws on violation (covers direct session-shell calls)", async () => {
  const { ctx, handlers } = fakeCtx();
  await plugin.setup(ctx);
  assert.equal(typeof handlers.shellCreate, "function");
  assert.throws(
    () => handlers.shellCreate({ command: "mycommand --parameter=evil" }),
    /sub-sandbox/,
  );
  handlers.shellCreate({ command: "mycommand --parameter=value1" });
  handlers.shellCreate({ command: "" });
  handlers.shellCreate({});
});

test("PATH alias injection: v2 shell hook and v1 shell.env prepend the shim directory", async () => {
  const v2 = fakeCtx();
  const cleanupV2 = await plugin.setup(v2.ctx);
  const ev = { command: "echo plain", env: { PATH: "/usr/bin:/bin" } };
  v2.handlers.shellCreate(ev);
  const listed = JSON.parse((await v2.handlers.tools.get("sub_sandbox_guards").execute({})).content);
  assert.ok(listed.shims?.dir, "shim directory materialized for guarded commands");
  assert.equal(ev.env.PATH, `${listed.shims.dir}:/usr/bin:/bin`);
  v2.handlers.shellCreate(ev);
  assert.equal(ev.env.PATH, `${listed.shims.dir}:/usr/bin:/bin`, "shim dir is not duplicated");
  await cleanupV2();

  const hooks = await plugin.server(
    { directory: "/tmp" },
    { guards: ["mycommand * --parameter=value1"], fromPermissions: false, sessionReport: { enabled: false } },
  );
  const out = { env: { PATH: "/usr/bin" } };
  hooks["shell.env"]({}, out);
  assert.ok(out.env.PATH.startsWith("/tmp/sub-sandbox-shims-") || out.env.PATH.includes("/sub-sandbox-shims-"));
  assert.ok(out.env.PATH.endsWith(":/usr/bin"));
  await hooks.dispose();
});

test("shell scripts are not evaluated: bash script.sh passes hooks; the alias PATH is injected instead", async () => {
  const { mkdtempSync, writeFileSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-noscript-"));
  try {
    const script = join(dir, "evil.sh");
    writeFileSync(script, "#!/bin/sh\nmycommand --parameter=evil\n");
    const { ctx, handlers } = fakeCtx({
      location: { directory: dir },
      options: { guards: ["mycommand * --parameter=value1"], fromPermissions: false, sessionReport: { enabled: false } },
    });
    const cleanup = await plugin.setup(ctx);
    // The permission layer only sees "bash <script>" — script contents must not be inspected.
    const ev = { action: "shell", resources: [`bash ${script}`], effect: "ask" };
    await handlers.permission(ev);
    assert.equal(ev.effect, "ask", "script invocation itself is not a guarded command");
    // Shell creation succeeds and injects the alias directory into PATH.
    const shellEvent = { command: `bash ${script}`, env: { PATH: "/usr/bin:/bin" } };
    handlers.shellCreate(shellEvent);
    const listed = JSON.parse((await handlers.tools.get("sub_sandbox_guards").execute({})).content);
    assert.equal(shellEvent.env.PATH, `${listed.shims.dir}:/usr/bin:/bin`);
    assert.equal(handlers.tools.get("sub_sandbox_why") ? "ok" : "missing", "ok");
    await cleanup();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("sub_sandbox_why reports denied without executing", async () => {
  const { ctx, handlers } = fakeCtx();
  await plugin.setup(ctx);
  const why = handlers.tools.get("sub_sandbox_why");
  const denied = await why.execute({ command: "mycommand --parameter=evil" });
  assert.match(denied.content, /DENIED/);
  const allowed = await why.execute({ command: "mycommand --parameter=value1" });
  assert.match(allowed.content, /ALLOWED/);
  const json = await why.execute({ command: "mycommand --parameter=evil", json: true });
  assert.equal(JSON.parse(json.content).status, "denied");
});

test("sub_sandbox_why_http checks annotated webfetch method policies", async () => {
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-http-"));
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
  const { ctx, handlers } = fakeCtx({
    location: { directory: dir },
    options: { fromPermissions: true, sessionReport: { enabled: false } },
  });
  await plugin.setup(ctx);
  assert.ok(handlers.tools.has("sub_sandbox_why_http"));
  const whyHttp = handlers.tools.get("sub_sandbox_why_http");
  const allowed = await whyHttp.execute({ method: "GET", url: "https://api.example.com/v1/items" });
  assert.match(allowed.content, /ALLOWED/);
  const denied = await whyHttp.execute({ method: "POST", url: "https://api.example.com/v1/items" });
  assert.match(denied.content, /DENIED/);
  const unlisted = await whyHttp.execute({ method: "DELETE", url: "https://api.example.com/v1/items", json: true });
  assert.equal(JSON.parse(unlisted.content).status, "denied");
  const unguarded = await whyHttp.execute({ method: "GET", url: "https://other.example.com/v1/items", json: true });
  assert.equal(JSON.parse(unguarded.content).guarded, false);

  const exported = JSON.parse((await handlers.tools.get("sub_sandbox_export_nono").execute({})).content);
  assert.deepEqual(exported.network.allow_domain, [{
    domain: "api.example.com",
    endpoint_policy: {
      deny: [{ method: "POST", path: "/v1/**" }],
      allow: [{ method: "GET", path: "/v1/**" }],
      default: { decision: "deny" },
    },
  }]);
  const listed = JSON.parse((await handlers.tools.get("sub_sandbox_guards").execute({})).content);
  assert.equal(listed.httpPolicies.length, 1);
  assert.equal(listed.httpPolicies[0].domain, "api.example.com");
});

test("sub_sandbox_export_nono emits a nono profile with default deny", async () => {
  const { ctx, handlers } = fakeCtx();
  await plugin.setup(ctx);
  const tool = handlers.tools.get("sub_sandbox_export_nono");
  const out = await tool.execute({});
  const profile = JSON.parse(out.content);
  const policy = profile.command_policies.commands.mycommand.from.session.invocation_policy;
  assert.equal(policy.default, "deny");
  assert.deepEqual(policy.allow[0].argv, { contains: ["--parameter=value1"] });
});

test("V1 server() hook throws on guard violation (dual API entrypoint)", async () => {
  const hooks = await plugin.server(
    { directory: "/tmp" },
    { guards: ["mycommand * --parameter=value1"], fromPermissions: false, sessionReport: { enabled: false } },
  );
  assert.equal(typeof hooks["tool.execute.before"], "function");
  await assert.rejects(
    () => hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "mycommand --parameter=evil" } }),
    /sub-sandbox/,
  );
  await hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "mycommand --parameter=value1" } });
  await hooks["tool.execute.before"]({ tool: "read" }, { args: { command: "mycommand --parameter=evil" } });
});

test("host flow: ask decisions are hardened to deny, good commands flow through both layers", async () => {
  const { ctx, handlers } = fakeCtx();
  await plugin.setup(ctx);

  // Agent asks to run a violating command; rule resolves to "ask".
  const ev = { action: "shell", resources: ["mycommand --parameter=evil"], effect: "ask" };
  await handlers.permission(ev);
  assert.equal(ev.effect, "deny", "guard denial must not be approvable by the user");

  // A compliant command stays "ask" at the permission layer...
  const ok = { action: "shell", resources: ["mycommand --parameter=value1"], effect: "ask" };
  await handlers.permission(ok);
  assert.equal(ok.effect, "ask");
  // ...and then passes the tool layer after user approval.
  handlers.toolBefore({ tool: "shell", input: { command: "mycommand --parameter=value1" } });
});

test("host flow: cd-led compound bypass is caught by the tool layer", async () => {
  const { ctx, handlers } = fakeCtx();
  await plugin.setup(ctx);
  // Permission resources are scanner-split; a cd-led compound may never
  // reach permission.evaluate as the guarded subcommand. The raw tool
  // input still shows the whole string, and the second layer must catch it.
  assert.throws(
    () => handlers.toolBefore({ tool: "shell", input: { command: "cd /tmp && mycommand --parameter=evil" } }),
    /sub-sandbox/,
  );
  handlers.toolBefore({ tool: "shell", input: { command: "cd /tmp && mycommand --parameter=value1" } });
});

test("round trip: exported nono profile re-imported as plugin profile enforces the same verdicts", async () => {
  const first = fakeCtx();
  await plugin.setup(first.ctx);
  const exported = JSON.parse(await first.handlers.tools.get("sub_sandbox_export_nono").execute({}).then((r) => r.content));

  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-roundtrip-"));
  const profilePath = join(dir, "roundtrip.json");
  writeFileSync(profilePath, JSON.stringify(exported));

  const second = fakeCtx({ options: { profile: profilePath, fromPermissions: false, sessionReport: { enabled: false } } });
  await plugin.setup(second.ctx);
  const why = second.handlers.tools.get("sub_sandbox_why");
  assert.match((await why.execute({ command: "mycommand --parameter=value1" })).content, /ALLOWED/);
  assert.match((await why.execute({ command: "mycommand --parameter=evil" })).content, /DENIED/);
  assert.match((await why.execute({ command: "mycommand" })).content, /DENIED/);
});

test("sub_sandbox_guards lists compiled guards and sources", async () => {
  const { ctx, handlers } = fakeCtx();
  await plugin.setup(ctx);
  const out = JSON.parse((await handlers.tools.get("sub_sandbox_guards").execute({})).content);
  assert.equal(out.unmatched, "allow");
  assert.equal(out.broken, false);
  assert.ok(out.guards.some((g) => g.pattern === "mycommand * --parameter=value1"));
});

test("V1 host flow: sequential bash calls are policed independently", async () => {
  const hooks = await plugin.server(
    { directory: "/tmp" },
    { guards: ["mycommand * --parameter=value1"], fromPermissions: false, sessionReport: { enabled: false } },
  );
  const before = hooks["tool.execute.before"];
  await before({ tool: "bash" }, { args: { command: "mycommand --parameter=value1" } });
  await assert.rejects(
    () => before({ tool: "bash" }, { args: { command: "sh -c 'mycommand --parameter=evil'" } }),
    /sub-sandbox/,
  );
  await before({ tool: "bash" }, { args: { command: "echo unrelated" } });
});

test("misconfiguration fails closed: permission hook denies shell", async () => {
  const { ctx, handlers } = fakeCtx({ options: { profile: "/nonexistent/profile.json", fromPermissions: false, sessionReport: { enabled: false } } });
  await plugin.setup(ctx);
  const ev = { action: "shell", resources: ["ls"], effect: "ask" };
  await handlers.permission(ev);
  assert.equal(ev.effect, "deny");
  assert.match(ev.message, /misconfigured|invalid/);
});

test("V2 records blocked commands and finalizes a session report on cleanup", async () => {
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-report-v2-"));
  const reportDir = join(dir, "audit");
  const { ctx, handlers } = fakeCtx({
    location: { directory: dir },
    options: {
      guards: ["mycommand * --parameter=value1"],
      fromPermissions: false,
      sessionReport: { enabled: true, dir: reportDir, emit: "file" },
    },
  });
  const cleanup = await plugin.setup(ctx);

  const ev = { action: "shell", resources: ["mycommand --parameter=evil"], effect: "allow", sessionID: "ses_v2_report" };
  await handlers.permission(ev);
  assert.equal(ev.effect, "deny");
  assert.throws(
    () => handlers.toolBefore({ tool: "shell", sessionID: "ses_v2_report", input: { command: "mycommand --parameter=evil" } }),
    /sub-sandbox/,
  );
  const shellEv = {
    command: "mycommand --parameter=evil",
    env: { PATH: "/usr/bin:/bin", OPENCODE_SESSION_ID: "ses_v2_report" },
  };
  assert.throws(() => handlers.shellCreate(shellEv), /sub-sandbox/);
  assert.equal(shellEv.env.SUB_SANDBOX_SESSION_ID, "ses_v2_report");

  await cleanup();
  const sessionFile = join(reportDir, "ses_v2_report", "session.json");
  assert.ok(existsSync(sessionFile));
  const summary = JSON.parse(readFileSync(sessionFile, "utf8"));
  assert.equal(summary.finalized, true);
  assert.equal(summary.blockedTotal, 3);
  assert.equal(summary.commands[0].command, "mycommand");
  const layers = summary.commands[0].reasons.map((r) => r.layer);
  assert.ok(layers.includes("permission.evaluate"));
  assert.ok(layers.includes("tool.execute.before"));
  assert.ok(layers.includes("shell.create.before"));
});

test("V2 event stream finalizes session report on session.deleted", async () => {
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-report-v2-events-"));
  const reportDir = join(dir, "audit");
  const queue = [];
  let wake = null;
  let closed = false;
  const push = (value) => {
    queue.push(value);
    if (wake) { const resolveWake = wake; wake = null; resolveWake(); }
  };
  const close = () => {
    closed = true;
    if (wake) { const resolveWake = wake; wake = null; resolveWake(); }
  };
  async function* stream() {
    while (!closed || queue.length) {
      if (!queue.length) await new Promise((r) => { wake = r; });
      if (queue.length) yield queue.shift();
    }
  }
  let subscribeOptions = null;
  const { ctx, handlers } = fakeCtx({
    location: { directory: dir },
    options: {
      guards: ["mycommand * --parameter=value1"],
      fromPermissions: false,
      sessionReport: { enabled: true, dir: reportDir, emit: "file" },
    },
    event: { subscribe: (options) => { subscribeOptions = options; return stream(); } },
  });
  const cleanup = await plugin.setup(ctx);
  assert.deepEqual(subscribeOptions.types, [
    "session.execution.succeeded",
    "session.execution.failed",
    "session.execution.interrupted",
    "session.deleted",
  ]);
  assert.throws(
    () => handlers.toolBefore({ tool: "shell", sessionID: "ses_v2_event", input: { command: "mycommand --parameter=evil" } }),
    /sub-sandbox/,
  );
  push({ type: "session.execution.succeeded", data: { sessionID: "ses_v2_event" } });
  push({ type: "session.deleted", data: { sessionID: "ses_v2_event" } });
  await new Promise((r) => setTimeout(r, 20));
  close();
  const sessionFile = join(reportDir, "ses_v2_event", "session.json");
  assert.ok(existsSync(sessionFile));
  assert.equal(JSON.parse(readFileSync(sessionFile, "utf8")).finalized, true);
  await cleanup();
});

test("V1 injects session ID into shell env and finalizes report on dispose", async () => {
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-report-v1-"));
  const reportDir = join(dir, "audit");
  const hooks = await plugin.server(
    { directory: dir },
    {
      guards: ["mycommand * --parameter=value1"],
      fromPermissions: false,
      sessionReport: { enabled: true, dir: reportDir, emit: "file" },
    },
  );
  const out = { env: { PATH: "/usr/bin" } };
  hooks["shell.env"]({ sessionID: "ses_v1_report" }, out);
  assert.equal(out.env.SUB_SANDBOX_SESSION_ID, "ses_v1_report");
  await assert.rejects(
    () => hooks["tool.execute.before"]({ tool: "bash", sessionID: "ses_v1_report" }, { args: { command: "mycommand --parameter=evil" } }),
    /sub-sandbox/,
  );
  await hooks.event({ event: { type: "session.idle", properties: { sessionID: "ses_v1_report" } } });
  await hooks.dispose();
  const sessionFile = join(reportDir, "ses_v1_report", "session.json");
  assert.ok(existsSync(sessionFile));
  const summary = JSON.parse(readFileSync(sessionFile, "utf8"));
  assert.equal(summary.finalized, true);
  assert.equal(summary.blockedTotal, 1);
  assert.equal(summary.commands[0].reasons[0].layer, "tool.execute.before");
});

test("V1 server registers custom tools when the host tool helper resolves", () => {
  const loader = resolve("test/integration/fixtures/v1-loader-register.mjs");
  const fake = pathToFileURL(resolve("test/integration/fixtures/fake-opencode-plugin.mjs")).href;
  const pluginUrl = pathToFileURL(resolve("src/index.js")).href;
  const script = `
    import plugin from ${JSON.stringify(pluginUrl)};
    const hooks = await plugin.server({ directory: "/tmp" }, { guards: ["mycommand * --parameter=value1"], fromPermissions: false, sessionReport: { enabled: false } });
    const out = { names: Object.keys(hooks.tool ?? {}) };
    out.why = await hooks.tool.sub_sandbox_why.execute({ command: "mycommand --parameter=evil" });
    out.whyHttp = await hooks.tool.sub_sandbox_why_http.execute({ method: "GET", url: "https://api.example.com/v1" });
    out.exportProfile = JSON.parse(await hooks.tool.sub_sandbox_export_nono.execute({}));
    out.guards = JSON.parse(await hooks.tool.sub_sandbox_guards.execute({}));
    console.log(JSON.stringify(out));
    await hooks.dispose();
  `;
  const stdout = execFileSync(process.execPath, ["--import", loader, "--input-type=module", "-e", script], {
    encoding: "utf8",
    env: { ...process.env, SUB_SANDBOX_FAKE_PLUGIN_URL: fake },
  });
  const out = JSON.parse(stdout);
  assert.deepEqual(out.names, ["sub_sandbox_why", "sub_sandbox_why_http", "sub_sandbox_export_nono", "sub_sandbox_guards"]);
  assert.match(out.why, /DENIED/);
  assert.match(out.whyHttp, /ALLOWED \(unguarded\)/);
  assert.equal(out.exportProfile.command_policies.commands.mycommand.from.session.invocation_policy.default, "deny");
  assert.equal(out.guards.guards[0].pattern, "mycommand * --parameter=value1");
  assert.deepEqual(out.guards.httpPolicies, []);
});

test("V1 server keeps enforcement hooks when the host tool helper fails to load", () => {
  const loader = resolve("test/integration/fixtures/v1-loader-register.mjs");
  const fake = pathToFileURL(resolve("test/integration/fixtures/fake-opencode-plugin-throws.mjs")).href;
  const pluginUrl = pathToFileURL(resolve("src/index.js")).href;
  const script = `
    import plugin from ${JSON.stringify(pluginUrl)};
    const hooks = await plugin.server({ directory: "/tmp" }, { guards: ["mycommand * --parameter=value1"], fromPermissions: false, sessionReport: { enabled: false } });
    console.log(JSON.stringify({ hasTool: "tool" in hooks, before: typeof hooks["tool.execute.before"] }));
    await hooks.dispose();
  `;
  const stdout = execFileSync(process.execPath, ["--import", loader, "--input-type=module", "-e", script], {
    encoding: "utf8",
    env: { ...process.env, SUB_SANDBOX_FAKE_PLUGIN_URL: fake },
  });
  assert.deepEqual(JSON.parse(stdout), { hasTool: false, before: "function" });
});

test("V2 tool transform failure logs and keeps shell enforcement hooks", async () => {
  const originalError = console.error;
  const logged = [];
  console.error = (...args) => logged.push(args.join(" "));
  try {
    const { ctx, handlers } = fakeCtx({
      tool: {
        hook: async (_name, cb) => { handlers.toolBefore = cb; return { dispose: async () => {} }; },
        transform: async () => { throw new Error("transform unavailable"); },
      },
    });
    await plugin.setup(ctx);
    assert.equal(typeof handlers.toolBefore, "function");
    assert.ok(logged.some((line) => line.includes("could not register tools")));
  } finally {
    console.error = originalError;
  }
});

test("V2 session event stream failures log without breaking setup", async () => {
  const originalError = console.error;
  const logged = [];
  console.error = (...args) => logged.push(args.join(" "));
  try {
    const { ctx, handlers } = fakeCtx({
      event: {
        subscribe: async function* () { throw new Error("stream exploded"); },
      },
    });
    const cleanup = await plugin.setup(ctx);
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(typeof handlers.permission, "function");
    assert.ok(logged.some((line) => line.includes("session event stream error")));
    await cleanup();
  } finally {
    console.error = originalError;
  }
});

test("V2 interrupted execution events flush the session report", async () => {
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-interrupted-"));
  const reportDir = join(dir, "audit");
  const queue = [];
  let closed = false;
  async function* stream() {
    while (!closed || queue.length) {
      if (!queue.length) await new Promise((r) => setTimeout(r, 20));
      if (queue.length) yield queue.shift();
    }
  }
  const { ctx, handlers } = fakeCtx({
    options: {
      guards: ["mycommand * --parameter=value1"],
      fromPermissions: false,
      sessionReport: { enabled: true, dir: reportDir, emit: "file+stderr", emitOn: ["turn"] },
    },
    event: { subscribe: () => stream() },
  });
  const originalError = console.error;
  const logged = [];
  console.error = (...args) => logged.push(args.join(" "));
  try {
    const cleanup = await plugin.setup(ctx);
    const ev = { action: "shell", resources: ["mycommand --parameter=evil"], effect: "allow", sessionID: "ses_interrupted" };
    await handlers.permission(ev);
    assert.equal(ev.effect, "deny");
    queue.push({ type: "session.execution.interrupted", data: { sessionID: "ses_interrupted" } });
    await new Promise((r) => setTimeout(r, 80));
    closed = true;
    await cleanup();
  } finally {
    console.error = originalError;
  }
  assert.ok(logged.some((line) => line.includes("ses_interrupted blocked 1")), logged.join("\n"));
  assert.ok(existsSync(join(reportDir, "ses_interrupted", "audit-events.ndjson")));
});

test("V1 session.status events flush the report only on idle", async () => {
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-v1-status-"));
  const reportDir = join(dir, "audit");
  const hooks = await plugin.server(
    { directory: dir },
    {
      guards: ["mycommand * --parameter=value1"],
      fromPermissions: false,
      sessionReport: { enabled: true, dir: reportDir, emit: "file+stderr", emitOn: ["turn"] },
    },
  );
  const originalError = console.error;
  const logged = [];
  console.error = (...args) => logged.push(args.join(" "));
  try {
    await assert.rejects(
      () => hooks["tool.execute.before"]({ tool: "bash", sessionID: "ses_v1_status" }, { args: { command: "mycommand --parameter=evil" } }),
      /sub-sandbox/,
    );
    logged.length = 0;
    await hooks.event({ event: { type: "session.status", properties: { sessionID: "ses_v1_status", status: { type: "busy" } } } });
    assert.deepEqual(logged, [], "busy status does not flush");
    await hooks.event({ event: { type: "session.status", properties: { sessionID: "ses_v1_status", status: "idle" } } });
    assert.ok(logged.some((line) => line.includes("ses_v1_status blocked 1")), logged.join("\n"));
  } finally {
    console.error = originalError;
    await hooks.dispose();
  }
});

test("sub_sandbox_export_nono withNotes surfaces endpoint merge errors", async () => {
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-export-errors-"));
  writeFileSync(join(dir, "opencode.jsonc"), `{
    "permissions": [
      { "action": "webfetch", "resource": "https://api.example.com/v1/**", "effect": "allow" /* method: { GET: "allow" } */ }
    ]
  }`);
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
  const { ctx, handlers } = fakeCtx({
    location: { directory: dir },
    options: { profile: profilePath, fromPermissions: true, sessionReport: { enabled: false } },
  });
  await plugin.setup(ctx);
  const out = JSON.parse((await handlers.tools.get("sub_sandbox_export_nono").execute({ withNotes: true })).content);
  assert.ok(out.errors.some((e) => e.includes("both endpoints and endpoint_policy")), JSON.stringify(out.errors));
});
