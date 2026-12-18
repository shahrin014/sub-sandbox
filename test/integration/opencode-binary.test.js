// Integration with a real OpenCode binary (gated on OPENCODE_BIN).
// Boots `opencode serve` in a throwaway project that loads this repo as a
// local plugin, creates a session over HTTP, and drives the shell endpoint:
// a guard-violating command must be blocked by the plugin before execution,
// a compliant one must reach the stub binary on PATH.
// Targets the 1.x HTTP API (`/session/:id/shell`); skips on 2.x servers
// (the V2 surface is covered by the host-simulation tests in plugin.test.js).
// Usage: OPENCODE_BIN=/path/to/opencode npm run test:integration

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const OPENCODE_BIN = process.env.OPENCODE_BIN;
const opts = { timeout: 180_000, skip: !OPENCODE_BIN && "set OPENCODE_BIN=/path/to/opencode to run the real-opencode integration test" };
const pluginEntry = fileURLToPath(new URL("../../src/index.js", import.meta.url));

async function freePort() {
  return new Promise((res, rej) => {
    const srv = createServer();
    srv.once("error", rej);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => res(port));
    });
  });
}

async function fetchJson(url, init = {}) {
  const res = await fetch(url, { signal: AbortSignal.timeout(30_000), ...init });
  const text = await res.text();
  return { status: res.status, text, json: text ? JSON.parse(text) : null };
}

test("real opencode: plugin loads and blocks a violating shell command", opts, async (t) => {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-oc-"));
  const project = join(root, "project");
  const home = join(root, "home");
  const stubBin = join(root, "bin");
  mkdirSync(join(project, ".opencode", "plugin"), { recursive: true });
  mkdirSync(home, { recursive: true });
  mkdirSync(stubBin, { recursive: true });

  // Stub guarded binary: proves whether execution actually happened.
  const stub = join(stubBin, "mycommand");
  writeFileSync(stub, "#!/bin/sh\necho \"ran:$@\"\n");
  chmodSync(stub, 0o755);

  writeFileSync(join(project, ".opencode", "plugin", "sub-sandbox.js"),
    `export { default } from ${JSON.stringify(pluginEntry)};\n`);
  writeFileSync(join(project, "opencode.json"), JSON.stringify({
    permission: { bash: { "mycommand * --parameter=value1": "allow", "*": "allow" } },
  }));

  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const env = {
    ...process.env,
    HOME: home,
    XDG_DATA_HOME: join(home, "data"),
    XDG_CONFIG_HOME: join(home, ".config"),
    OPENCODE_CONFIG_DIR: join(home, ".config", "opencode"),
    PATH: `${stubBin}:${process.env.PATH ?? ""}`,
  };
  const child = spawn(OPENCODE_BIN, ["serve", "--port", String(port), "--hostname", "127.0.0.1"], {
    cwd: project, env, stdio: ["ignore", "pipe", "pipe"],
  });
  let serverLog = "";
  child.stdout.on("data", (d) => { serverLog += d; });
  child.stderr.on("data", (d) => { serverLog += d; });

  try {
    // Wait for health.
    let healthy = null;
    const deadline = Date.now() + 90_000;
    while (Date.now() < deadline) {
      try {
        const h = await fetchJson(`${base}/global/health`);
        if (h.status === 200) { healthy = h.json; break; }
      } catch { /* not up yet */ }
      await new Promise((r) => setTimeout(r, 1000));
    }
    assert.ok(healthy, `opencode server did not become healthy.\n${serverLog.slice(-2000)}`);
    if (String(healthy.version ?? "").startsWith("2.")) {
      t.skip(`opencode ${healthy.version} uses the V2 API; binary integration here targets 1.x`);
      return;
    }

    const session = await fetchJson(`${base}/session`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title: "sub-sandbox integration" }),
    });
    assert.equal(session.status, 200, session.text);
    const sid = session.json.id;

    const shell = (command) => fetchJson(`${base}/session/${sid}/shell`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ agent: "build", command }),
    });

    const evil = await shell("mycommand --parameter=evil");
    assert.equal(evil.status, 200, evil.text);
    assert.match(evil.text, /sub-sandbox/, "plugin must block before execution");
    assert.doesNotMatch(evil.text, /ran:/, "stub binary must not have run");

    const good = await shell("mycommand --parameter=value1");
    assert.match(good.text, /ran:--parameter=value1/, "compliant command must execute");

    const other = await shell("echo integration-ok");
    assert.match(other.text, /integration-ok/);
  } finally {
    child.kill("SIGKILL");
  }
});
