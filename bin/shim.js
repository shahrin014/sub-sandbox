#!/usr/bin/env node
// sub-sandbox alias/shim runner.
//
// Invoked by the generated PATH wrapper for a guarded command:
//   shim.js <configPath> <command> [args...]
// Checks the guards against the final argv (same `why` engine as the
// plugin and CLI) and, only when allowed, execs the intended binary with
// the shim directory removed from PATH resolution so it cannot recurse.
// Exit 126 means denied by the guard; 127 means the intended binary was
// not found or could not be spawned.

import { accessSync, constants, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { delimiter } from "node:path";
import { evaluateArgv, resolveExecutablePath } from "../src/guard.js";
import { appendReportEvent } from "../src/report.js";

function fail(message, code) {
  console.error(`[sub-sandbox] ${message}`);
  process.exit(code);
}

function main() {
  const [, , configPath, command, ...args] = process.argv;
  if (!configPath || !command) fail("shim invoked without config/command", 126);

  let config;
  try {
    config = JSON.parse(readFileSync(configPath, "utf8"));
  } catch (e) {
    fail(`shim config unreadable (${e.message}); refusing to run ${command}`, 126);
  }
  // Use the caller's actual working directory (a script may have cd'd);
  // config.cwd is only a fallback for unusual hosts.
  const cwd = process.cwd() || config.cwd;
  const shimDir = config.shimDir;
  const pathWithoutShim = String(process.env.PATH ?? "")
    .split(delimiter)
    .filter((p) => p !== "" && p !== shimDir)
    .join(delimiter);
  const resolveEnv = { ...process.env, PATH: pathWithoutShim };

  const guards = config.guards ?? [];
  const pinned = guards.find((g) => g.commandBase === command && g.executable)?.executable ?? null;
  let realPath = null;
  if (pinned) {
    try {
      accessSync(pinned, constants.X_OK);
      realPath = pinned;
    } catch {
      realPath = null;
    }
  } else {
    const resolved = resolveExecutablePath(command, cwd, resolveEnv);
    realPath = resolved.exists ? resolved.path : null;
  }

  const verdict = evaluateArgv(command, args, guards, {
    unmatched: config.unmatched,
    cwd,
    env: process.env,
    // Report the path the shim would execute so executable/sha256 pins are
    // checked against the real binary rather than the wrapper.
    resolveExecutable: () => (realPath ? { path: realPath, exists: true } : { path: pinned ?? command, exists: false }),
  });

  if (verdict.status === "denied") {
    const first = verdict.reasons.find((r) => r.code !== "guard_match") ?? verdict.reasons[0];
    const reasonCode = first?.code ?? "denied";
    const reason = first?.message ?? "guard denied this command";
    try {
      appendReportEvent(config.report ?? { enabled: false }, {
        sessionID: process.env.SUB_SANDBOX_SESSION_ID || process.env.OPENCODE_SESSION_ID || null,
        layer: "alias",
        command,
        commandName: command,
        argv: [command, ...args],
        cwd,
        reasonCode,
        reason,
      });
    } catch { /* reporting must never change the denial path */ }
    fail(`denied (${reasonCode}): ${reason} (alias for ${command})`, 126);
  }

  if (!realPath) fail(`${command}: intended binary not found on PATH (excluding shim directory)`, 127);

  const result = spawnSync(realPath, args, { stdio: "inherit", cwd, env: process.env });
  if (result.error) fail(`failed to execute ${realPath}: ${result.error.message}`, 127);
  process.exit(result.status ?? 1);
}

main();
