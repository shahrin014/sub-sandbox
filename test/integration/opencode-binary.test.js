// Integration with a real OpenCode binary, gated on OPENCODE_BIN.
// Boots `opencode serve` in a throwaway project that loads this repo as a
// local plugin, creates a session, and drives the shell endpoint:
// a guard-violating command must be blocked by the plugin before execution,
// a compliant one must reach the stub binary on PATH, and an unguarded
// command must still run.
// Supports both the 1.x HTTP API (`/session/:id/shell`) and the 2.x HTTP API
// (`/api/session`, `/api/shell`). Usage:
//   OPENCODE_BIN=/path/to/opencode npm run test:integration

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const OPENCODE_BIN = process.env.OPENCODE_BIN;
const OPENCODE_VERSION = process.env.OPENCODE_VERSION;
const opts = { timeout: 180_000, skip: !OPENCODE_BIN && "set OPENCODE_BIN=/path/to/opencode to run the real-opencode integration test" };
const pluginEntry = fileURLToPath(new URL("../../src/index.js", import.meta.url));
const pluginDir = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const PASSWORD = "sub-sandbox-integration-password";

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

function detectVersion(bin) {
  const res = spawnSync(bin, ["--version"], { encoding: "utf8", timeout: 60_000 });
  const text = `${res.stdout ?? ""}\n${res.stderr ?? ""}`;
  const match = /(\d+)\.(\d+)\.(\d+)/.exec(text);
  if (res.status !== 0 || !match) return null;
  return { major: Number(match[1]), version: match[0] };
}

async function terminate(child) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  await new Promise((resolveExit) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolveExit();
    };
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      finish();
    }, 5000);
    child.once("exit", finish);
    child.kill("SIGTERM");
  });
}

test(`real opencode${OPENCODE_VERSION ? ` ${OPENCODE_VERSION}` : ""}: plugin loads and blocks a violating shell command`, opts, async () => {
  const detected = detectVersion(OPENCODE_BIN);
  assert.ok(detected, `could not determine OpenCode version from ${OPENCODE_BIN} --version`);
  const isV2 = detected.major >= 2;

  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-oc-"));
  const project = join(root, "project");
  const home = join(root, "home");
  const stubBin = join(root, "bin");
  const marker = join(project, "called.marker");
  const modelsPath = join(project, "models.json");
  mkdirSync(project, { recursive: true });
  mkdirSync(home, { recursive: true });
  mkdirSync(stubBin, { recursive: true });
  writeFileSync(modelsPath, "{}");

  // Stub guarded binary: proves whether execution actually happened.
  const stub = join(stubBin, "mycommand");
  writeFileSync(stub, `#!/bin/sh\nprintf 'called:%s\\n' "$*" >> ${JSON.stringify(marker)}\nprintf 'ran:%s\\n' "$*"\n`);
  chmodSync(stub, 0o755);

  if (isV2) {
    writeFileSync(join(project, "opencode.json"), JSON.stringify({
      plugins: [{
        package: pluginDir,
        options: {
          guards: ["mycommand * --parameter=value1"],
          fromPermissions: false,
          sessionReport: { enabled: false },
        },
      }],
    }, null, 2));
  } else {
    writeFileSync(join(project, "opencode.json"), JSON.stringify({
      plugin: [[pluginDir, {
        guards: ["mycommand * --parameter=value1"],
        fromPermissions: false,
        sessionReport: { enabled: false },
      }]],
      permission: { bash: { "mycommand * --parameter=value1": "allow", "*": "allow" } },
    }));
  }

  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const imageConfigDir = process.env.OPENCODE_IMAGE_CONFIG_DIR;
  const env = {
    ...process.env,
    HOME: home,
    XDG_DATA_HOME: join(home, "data"),
    XDG_CONFIG_HOME: imageConfigDir ? "/opt" : join(home, ".config"),
    OPENCODE_CONFIG_DIR: imageConfigDir || join(home, ".config", "opencode"),
    OPENCODE_DISABLE_MODELS_FETCH: "1",
    OPENCODE_MODELS_PATH: modelsPath,
    OPENCODE_DISABLE_AUTOUPDATE: "1",
    ...(isV2 ? { OPENCODE_PASSWORD: PASSWORD, OPENCODE_SERVER_PASSWORD: PASSWORD } : {}),
    PATH: `${stubBin}:${process.env.PATH ?? ""}`,
  };
  const child = spawn(OPENCODE_BIN, ["serve", "--port", String(port), "--hostname", "127.0.0.1"], {
    cwd: project, env, stdio: ["ignore", "pipe", "pipe"],
  });
  let serverLog = "";
  child.stdout.on("data", (d) => { serverLog += d; });
  child.stderr.on("data", (d) => { serverLog += d; });

  const auth = isV2
    ? { Authorization: `Basic ${Buffer.from(`opencode:${PASSWORD}`).toString("base64")}` }
    : {};
  const jsonHeaders = { ...auth, "Content-Type": "application/json" };
  async function fetchJson(url, init = {}) {
    let res;
    try {
      res = await fetch(url, {
        signal: AbortSignal.timeout(30_000),
        ...init,
        headers: { ...auth, ...(init.headers ?? {}) },
      });
    } catch (e) {
      assert.fail(`request ${init.method ?? "GET"} ${url} failed: ${e.message}\n${serverLog.slice(-4000)}`);
    }
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { /* keep text for diagnostics */ }
    return { status: res.status, text, json };
  }

  try {
    // Wait for health/readiness.
    let healthy = null;
    const healthPath = isV2 ? "/api/info" : "/global/health";
    const deadline = Date.now() + 90_000;
    while (Date.now() < deadline) {
      try {
        const h = await fetchJson(`${base}${healthPath}`);
        if (h.status === 200 && h.json?.version) { healthy = h.json; break; }
      } catch { /* not up yet */ }
      await new Promise((r) => setTimeout(r, 1000));
    }
    assert.ok(healthy, `opencode server did not become healthy.\n${serverLog.slice(-2000)}`);
    if (isV2) assert.ok(String(healthy.version).startsWith("2."), `expected OpenCode 2.x, got ${healthy.version}`);

    let runShell;
    if (isV2) {
      const session = await fetchJson(`${base}/api/session`, {
        method: "POST",
        headers: jsonHeaders,
        body: JSON.stringify({ title: "sub-sandbox integration" }),
      });
      assert.equal(session.status, 200, session.text);
      assert.ok(session.json?.data?.id, session.text);

      let pluginState = null;
      const pluginDeadline = Date.now() + 15_000;
      while (Date.now() < pluginDeadline) {
        const list = await fetchJson(`${base}/api/plugin`);
        assert.equal(list.status, 200, list.text);
        const plugins = list.json?.data ?? [];
        pluginState = plugins.find((plugin) => plugin.id === "sub-sandbox") ?? null;
        if (pluginState?.state?.status === "failed") {
          assert.fail(`sub-sandbox plugin failed to load: ${pluginState.state.error}`);
        }
        if (pluginState?.state?.status === "active") break;
        await new Promise((r) => setTimeout(r, 100));
      }
      assert.equal(pluginState?.state?.status, "active", `sub-sandbox plugin did not activate\n${serverLog.slice(-4000)}`);

      runShell = async (command) => {
        const created = await fetchJson(`${base}/api/shell`, {
          method: "POST",
          headers: jsonHeaders,
          body: JSON.stringify({ command, cwd: project }),
        });
        if (created.status !== 200) {
          return { status: created.status, text: created.text, output: created.text };
        }
        const id = created.json?.data?.id;
        assert.ok(id, `missing shell id: ${created.text}`);
        let info = null;
        const until = Date.now() + 30_000;
        while (Date.now() < until) {
          const got = await fetchJson(`${base}/api/shell/${encodeURIComponent(id)}`);
          assert.equal(got.status, 200, got.text);
          info = got.json?.data;
          if (info && info.status !== "running") break;
          await new Promise((r) => setTimeout(r, 100));
        }
        assert.ok(info && info.status !== "running", `shell ${id} did not finish: ${JSON.stringify(info)}\n${serverLog.slice(-2000)}`);
        const out = await fetchJson(`${base}/api/shell/${encodeURIComponent(id)}/output`);
        assert.equal(out.status, 200, out.text);
        return { status: 200, text: out.text, output: out.json?.data?.output ?? "" };
      };
    } else {
      const session = await fetchJson(`${base}/session`, {
        method: "POST",
        headers: jsonHeaders,
        body: JSON.stringify({ title: "sub-sandbox integration" }),
      });
      assert.equal(session.status, 200, session.text);
      const sid = session.json.id;
      runShell = async (command) => {
        const res = await fetchJson(`${base}/session/${sid}/shell`, {
          method: "POST",
          headers: jsonHeaders,
          body: JSON.stringify({
            agent: "build",
            model: { providerID: "opencode", modelID: "default" },
            command,
          }),
        });
        return { status: res.status, text: res.text, output: res.text };
      };
    }

    const evil = await runShell("mycommand --parameter=evil");
    assert.ok(
      evil.status >= 400 || /\[sub-sandbox\] denied/.test(evil.text),
      `expected guard denial, got ${evil.status}: ${evil.text}\n${serverLog.slice(-4000)}`,
    );
    assert.doesNotMatch(evil.output, /ran:/, "stub binary must not have run");
    assert.equal(existsSync(marker), false, "stub marker must not exist after denied command");

    const good = await runShell("mycommand --parameter=value1");
    assert.equal(good.status, 200, good.text);
    assert.match(good.output, /ran:--parameter=value1/, "compliant command must execute");
    assert.ok(existsSync(marker), "stub marker must exist after compliant command");

    const other = await runShell("echo integration-ok");
    assert.equal(other.status, 200, other.text);
    assert.match(other.output, /integration-ok/);
  } finally {
    await terminate(child);
  }
});
