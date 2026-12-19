// PATH alias/shim generation.
//
// The standard enforcement for script-invoked commands: every guarded
// command name gets an executable wrapper in a private shim directory
// that is prepended to PATH via the shell hooks (v2 shell.create.before,
// v1 shell.env). When any process — including a shell script run by the
// agent — resolves the command through PATH, the wrapper runs first,
// evaluates the guards against its argv using the shared `why` engine,
// and only then execs the intended binary. Shell scripts are never
// parsed or read.

import { accessSync, chmodSync, constants, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";

const RUNNER_PATH = fileURLToPath(new URL("../bin/shim.js", import.meta.url));

function shQuote(value) {
  return `'${String(value).replaceAll("'", `'\\''`)}'`;
}

function isExecutableFile(path) {
  try {
    accessSync(path, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function isCompiledBunExecutable(proc) {
  const bun = proc.bun;
  if (bun && typeof bun.isStandaloneExecutable === "boolean") return bun.isStandaloneExecutable;
  const main = typeof bun?.main === "string" ? bun.main : proc.argv?.[1];
  return typeof main === "string" && (
    main.startsWith("/$bunfs/") ||
    main.startsWith("$bunfs") ||
    /^[A-Za-z]:[\\/]~BUN[\\/]/.test(main)
  );
}

// A JavaScript runtime capable of running bin/shim.js. Under Node that is
// the current executable; under plain Bun it is the bun executable. A
// compiled Bun binary (such as a bundled CLI) cannot run an external script,
// so fall back to node/bun on PATH instead of picking process.execPath.
export function resolveRuntimePath(env = process.env, proc = {
  execPath: process.execPath,
  versions: process.versions,
  argv: process.argv,
  bun: globalThis.Bun,
}) {
  const exec = proc.execPath;
  const bun = Boolean(proc.versions?.bun);
  const compiledBun = bun && isCompiledBunExecutable(proc);
  if (!bun && proc.versions?.node && exec) return exec;
  if (bun && exec && !compiledBun) return exec;
  const names = bun && !compiledBun ? ["bun", "node"] : ["node", "bun"];
  for (const dir of String(env.PATH ?? "").split(delimiter)) {
    if (!dir) continue;
    for (const name of names) {
      const candidate = join(dir, name);
      if (isExecutableFile(candidate)) return candidate;
    }
  }
  if (bun && !compiledBun) return exec || "bun";
  return "node";
}

export function prependShimToPath(pathValue, shimDir) {
  if (!shimDir) return pathValue ?? "";
  const parts = String(pathValue ?? "").split(delimiter).filter((p) => p !== "");
  if (!parts.includes(shimDir)) parts.unshift(shimDir);
  return parts.join(delimiter);
}

function shimScript({ command, runtime, runner = RUNNER_PATH, configPath }) {
  return [
    "#!/bin/sh",
    `# sub-sandbox guard alias for ${command.replace(/[^\w.+-]/g, "_")}: checks permissions before calling the intended binary.`,
    `exec ${shQuote(runtime)} ${shQuote(runner)} ${shQuote(configPath)} ${shQuote(command)} "$@"`,
    "",
  ].join("\n");
}

// Create the shim directory and wrappers for every guarded command name.
// Returns {dir, rootDir, configPath, commandNames, files, runtime, cleanup}.
export function materializeShims({ guards, unmatched = "allow", cwd = process.cwd(), env = process.env, runtime, report = null } = {}) {
  const commandNames = [...new Set((guards ?? []).map((g) => g.commandBase).filter((name) => typeof name === "string" && name.length > 0 && !name.includes("/") && name !== "." && name !== ".."))];
  if (!commandNames.length) {
    return { dir: null, rootDir: null, configPath: null, commandNames: [], files: [], runtime: null, cleanup: () => {} };
  }
  const rootDir = mkdtempSync(join(tmpdir(), "sub-sandbox-shims-"));
  const dir = join(rootDir, "bin");
  mkdirSync(dir);
  const configPath = join(rootDir, "shim-config.json");
  const resolvedRuntime = runtime ?? resolveRuntimePath(env);
  const config = { guards, unmatched, cwd, shimDir: dir, report };
  writeFileSync(configPath, JSON.stringify(config, null, 2));

  const files = [];
  for (const name of commandNames) {
    const wrapperPath = join(dir, name);
    writeFileSync(wrapperPath, shimScript({ command: name, runtime: resolvedRuntime, configPath }));
    chmodSync(wrapperPath, 0o755);
    files.push(wrapperPath);
  }
  return {
    dir,
    rootDir,
    configPath,
    commandNames,
    files,
    runtime: resolvedRuntime,
    cleanup: () => rmSync(rootDir, { recursive: true, force: true }),
  };
}
