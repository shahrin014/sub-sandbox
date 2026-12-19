// Alias/shim integration tests.
// Proves the standard path for shell-script invocations: a guarded
// command is replaced by a PATH alias (wrapper) that checks guards before
// calling the intended binary, so a command set as deny cannot be run
// from inside a shell script — without parsing or reading the script.
// The "intended binary" here is a harmless test stub writing a marker; no
// real guarded command is executed. Run only where subprocess spawning is
// permitted (see AGENTS.md).

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { loadPermissions } from "../scenarios/helpers.js";
import { materializeShims, prependShimToPath } from "../../src/shims.js";

function fixture(permissions, name, report = null, extraEnv = {}) {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-alias-"));
  const realBin = join(root, "real-bin");
  const scripts = join(root, "scripts");
  const marker = join(root, "called.marker");
  mkdirSync(realBin, { recursive: true });
  mkdirSync(scripts, { recursive: true });
  const stub = join(realBin, "mycommand");
  writeFileSync(stub, `#!/bin/sh\nprintf 'called:%s\\n' "$*" >> ${JSON.stringify(marker)}\nprintf 'ran:%s\\n' "$*"\n`);
  chmodSync(stub, 0o755);
  const { loaded } = loadPermissions(permissions, name);
  const shims = materializeShims({ guards: loaded.guards, unmatched: loaded.unmatched, cwd: root, report });
  const env = {
    ...process.env,
    ...extraEnv,
    PATH: prependShimToPath(`${realBin}:${process.env.PATH ?? ""}`, shims.dir),
  };
  const writeScript = (fileName, body) => {
    const p = join(scripts, fileName);
    writeFileSync(p, `#!/bin/sh\n${body}\n`);
    return p;
  };
  const runScript = (fileName) => spawnSync("sh", [join(scripts, fileName)], { cwd: root, env, encoding: "utf8", timeout: 30_000 });
  const cleanup = () => {
    shims.cleanup();
    rmSync(root, { recursive: true, force: true });
  };
  return { root, marker, shims, env, writeScript, runScript, cleanup };
}

test("deny rule: command set as deny cannot run from inside a shell script (alias blocks)", () => {
  const f = fixture([
    { action: "shell", resource: "*", effect: "allow" },
    { action: "shell", resource: "mycommand * --parameter=value1", effect: "deny" },
  ], "alias-deny");
  try {
    f.writeScript("evil.sh", "mycommand --parameter=value1");
    const denied = f.runScript("evil.sh");
    assert.equal(denied.status, 126, denied.stderr);
    assert.match(denied.stderr, /\[sub-sandbox\] denied/);
    assert.doesNotMatch(denied.stdout, /ran:/, "intended binary must not be invoked");
    assert.equal(existsSync(f.marker), false, "stub marker must not exist after denied script");

    f.writeScript("ok.sh", "mycommand --parameter=other");
    const allowed = f.runScript("ok.sh");
    assert.equal(allowed.status, 0, allowed.stderr);
    assert.match(allowed.stdout, /ran:--parameter=other/);
    assert.match(readFileSync(f.marker, "utf8"), /called:--parameter=other/);
  } finally {
    f.cleanup();
  }
});

test("allow rule: script invoking wrong value is denied by alias; mandatory value reaches the binary", () => {
  const f = fixture([
    { action: "shell", resource: "mycommand * --parameter=value1", effect: "allow" },
  ], "alias-allow");
  try {
    f.writeScript("wrong.sh", "mycommand --parameter=evil");
    const denied = f.runScript("wrong.sh");
    assert.equal(denied.status, 126, denied.stderr);
    assert.doesNotMatch(denied.stdout, /ran:/);
    assert.equal(existsSync(f.marker), false);

    f.writeScript("good.sh", "mycommand --parameter=value1");
    const allowed = f.runScript("good.sh");
    assert.equal(allowed.status, 0, allowed.stderr);
    assert.match(allowed.stdout, /ran:--parameter=value1/);
    assert.match(readFileSync(f.marker, "utf8"), /called:--parameter=value1/);

    // A script that cd's elsewhere still reaches the real binary in that cwd.
    mkdirSync(join(f.root, "elsewhere"), { recursive: true });
    f.writeScript("cd.sh", "cd elsewhere && pwd && mycommand --parameter=value1");
    const moved = f.runScript("cd.sh");
    assert.equal(moved.status, 0, moved.stderr);
    assert.match(moved.stdout, /elsewhere/);
    assert.match(moved.stdout, /ran:--parameter=value1/);
  } finally {
    f.cleanup();
  }
});

test("alias denial appends a report event with the session ID", () => {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-alias-report-"));
  const realBin = join(root, "real-bin");
  const scripts = join(root, "scripts");
  const reportDir = join(root, "report");
  mkdirSync(realBin, { recursive: true });
  mkdirSync(scripts, { recursive: true });
  const stub = join(realBin, "mycommand");
  writeFileSync(stub, "#!/bin/sh\nprintf 'ran:%s\\n' \"$*\"\n");
  chmodSync(stub, 0o755);
  const { loaded } = loadPermissions([
    { action: "shell", resource: "mycommand * --parameter=value1", effect: "allow" },
  ], "alias-report");
  const shims = materializeShims({
    guards: loaded.guards,
    unmatched: loaded.unmatched,
    cwd: root,
    report: { enabled: true, dir: reportDir, redactArgs: true, maxCommandLength: 240 },
  });
  try {
    const script = join(scripts, "report.sh");
    writeFileSync(script, "#!/bin/sh\nmycommand --parameter=evil\n");
    const env = {
      ...process.env,
      SUB_SANDBOX_SESSION_ID: "ses_alias_test",
      PATH: prependShimToPath(`${realBin}:${process.env.PATH ?? ""}`, shims.dir),
    };
    const result = spawnSync("sh", [script], { cwd: root, env, encoding: "utf8", timeout: 30_000 });
    assert.equal(result.status, 126, result.stderr);
    const eventFile = join(reportDir, "ses_alias_test", "audit-events.ndjson");
    assert.ok(existsSync(eventFile));
    const event = JSON.parse(readFileSync(eventFile, "utf8").trim());
    assert.equal(event.layer, "alias");
    assert.equal(event.command, "mycommand");
    assert.equal(event.sessionID, "ses_alias_test");
    assert.equal(event.reasonCode, "pattern_mismatch");
  } finally {
    shims.cleanup();
    rmSync(root, { recursive: true, force: true });
  }
});

test("alias also guards compound and nested script invocations; why reports denial", () => {
  const f = fixture([
    { action: "shell", resource: "mycommand * --parameter=value1", effect: "allow" },
  ], "alias-compound");
  try {
    f.writeScript("compound.sh", "echo before && mycommand --parameter=evil; exit 3");
    const res = f.runScript("compound.sh");
    assert.equal(res.status, 3, res.stderr);
    assert.match(res.stdout, /before/);
    assert.match(res.stderr, /\[sub-sandbox\] denied/);
    assert.doesNotMatch(res.stdout, /ran:/);
    assert.equal(existsSync(f.marker), false);
  } finally {
    f.cleanup();
  }
});

test("shim runner handles unreadable config and pinned executables", () => {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-shim-direct-"));
  const shimBin = resolve("bin/shim.js");
  try {
    const unreadable = spawnSync(process.execPath, [shimBin, join(root, "missing.json"), "mycommand"], {
      cwd: root,
      encoding: "utf8",
    });
    assert.equal(unreadable.status, 126, unreadable.stderr);
    assert.match(unreadable.stderr, /shim config unreadable/);

    const stub = join(root, "mycommand");
    writeFileSync(stub, "#!/bin/sh\nprintf 'pinned:%s\\n' \"$*\"\n");
    chmodSync(stub, 0o755);
    const config = (executable) => {
      const path = join(root, `config-${executable ? "pinned" : "missing"}.json`);
      writeFileSync(path, JSON.stringify({
        shimDir: join(root, "shims"),
        cwd: root,
        unmatched: "allow",
        guards: [{
          command: "mycommand",
          effect: "allow",
          commandBase: "mycommand",
          segments: [{ type: "any" }],
          requiredFlags: [],
          sourcePattern: "mycommand *",
          source: null,
          executable,
          sha256: null,
          denyTokens: [],
          denyFlags: [],
          denySequences: [],
        }],
        report: { enabled: false },
      }));
      return path;
    };

    const ok = spawnSync(process.execPath, [shimBin, config(stub), "mycommand", "--x"], {
      cwd: root,
      encoding: "utf8",
    });
    assert.equal(ok.status, 0, ok.stderr);
    assert.match(ok.stdout, /pinned:--x/);

    const missing = spawnSync(process.execPath, [shimBin, config(join(root, "absent-bin")), "mycommand", "--x"], {
      cwd: root,
      encoding: "utf8",
    });
    assert.equal(missing.status, 126, missing.stderr);
    assert.match(missing.stderr, /denied/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
