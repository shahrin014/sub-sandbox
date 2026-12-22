import { test } from "node:test";
import assert from "node:assert/strict";
import {
  buildGuard,
  compileExplicitGuard,
  compilePatternGuard,
  evaluateCommandString,
  formatWhy,
  matcherToSegments,
  resolveExecutablePath,
  tokenizePattern,
} from "../../src/guard.js";

const guards = [compilePatternGuard("mycommand * --parameter=value1")];
const ev = (s, opts) => evaluateCommandString(s, guards, opts);

test("mandatory parameter with mandatory value (canonical example)", () => {
  assert.equal(ev("mycommand --parameter=value1").status, "allowed");
  assert.equal(ev("mycommand some positional --parameter=value1").status, "allowed");
  assert.equal(ev("mycommand --parameter=evil").status, "denied");
  assert.equal(ev("mycommand something").status, "denied");
  assert.equal(ev("mycommand --parameter value1").status, "denied");
});

test("conflicting and duplicate occurrences are denied even beside a good one", () => {
  assert.equal(ev("mycommand --parameter=value1 --parameter=evil").status, "denied");
  assert.equal(ev("mycommand --parameter=evil --parameter=value1").status, "denied");
  assert.equal(ev("mycommand --parameter=value1 --parameter=value1").status, "denied");
  assert.equal(ev("mycommand --parameter=value1 --parameter value1").status, "denied");
  assert.equal(ev("mycommand --para=value1").status, "denied");
});

test("token position from the glob is enforced", () => {
  assert.equal(ev("mycommand --parameter=value1 trailing").status, "denied");
  const g2 = [compilePatternGuard("mycommand * --parameter=value1 *")];
  assert.equal(evaluateCommandString("mycommand --parameter=value1 trailing", g2, {}).status, "allowed");
});

test("path variants of the same command are still guarded", () => {
  assert.equal(ev("/usr/bin/mycommand --parameter=value1").status, "allowed");
  assert.equal(ev("/usr/bin/mycommand --parameter=evil").status, "denied");
  assert.equal(ev("./mycommand --parameter=evil").status, "denied");
  assert.equal(ev('"mycommand" --parameter=evil').status, "denied");
});

test("wrappers cannot bypass the guard", () => {
  assert.equal(ev("env FOO=1 mycommand --parameter=evil").status, "denied");
  assert.equal(ev("sudo mycommand --parameter=evil").status, "denied");
  assert.equal(ev("timeout 5 mycommand --parameter=evil").status, "denied");
  assert.equal(ev("command mycommand --parameter=evil").status, "denied");
  assert.equal(ev("env FOO=1 mycommand --parameter=value1").status, "allowed");
});

test("dangerous env prefixes are denied", () => {
  assert.equal(ev("LD_PRELOAD=/tmp/x.so mycommand --parameter=value1").status, "denied");
  assert.equal(ev("PATH=/tmp/evil:$PATH mycommand --parameter=value1").status, "denied");
  assert.equal(ev("PYTHONPATH=/tmp/x mycommand --parameter=value1").status, "denied");
});

test("compound commands, substitutions and shells cannot smuggle a bypass", () => {
  assert.equal(ev("mycommand --parameter=value1 && mycommand --parameter=evil").status, "denied");
  assert.equal(ev("echo $(mycommand --parameter=evil)").status, "denied");
  assert.equal(ev('sh -c "mycommand --parameter=evil"').status, "denied");
  assert.equal(ev('sh -c "mycommand --parameter=value1"').status, "allowed");
  assert.equal(ev("eval mycommand --parameter=evil").status, "denied");
  assert.equal(ev("python3 -c \"import os; os.system('mycommand --parameter=evil')\"").status, "denied");
  assert.equal(ev('bash -c "$SCRIPT"').status, "denied");
});

test("mandatory parameter does not transfer across compound subcommands", () => {
  const one = [compilePatternGuard("mycommand1 * --parameter1=value1")];
  const both = [...one, compilePatternGuard("mycommand2 * --parameter2=value2")];

  // The parameter appears only in the SECOND subcommand: mycommand1 itself
  // carries no mandatory parameter, so the compound is denied (the deny
  // reason is pinned to the mycommand1 subcommand).
  const smuggled = evaluateCommandString("mycommand1 && mycommand2 --parameter1=value1", one, {});
  assert.equal(smuggled.status, "denied");
  assert.ok(smuggled.reasons.some((r) => r.subcommand.startsWith("mycommand1")));
  assert.equal(evaluateCommandString("mycommand1 && mycommand2 --parameter1=value1", both, {}).status, "denied");
  assert.equal(evaluateCommandString("mycommand1 | mycommand2 --parameter1=value1", both, {}).status, "denied");

  // Each guarded subcommand must carry its OWN mandatory parameter.
  assert.equal(evaluateCommandString("mycommand1 --parameter1=value1 && mycommand2 --parameter2=value2", both, {}).status, "allowed");
  assert.equal(evaluateCommandString("mycommand1 --parameter1=value1 | mycommand2 --parameter2=value2", both, {}).status, "allowed");
  assert.equal(evaluateCommandString("mycommand1 --parameter1=value1 && mycommand2 --parameter1=value1", both, {}).status, "denied");

  // An unguarded second subcommand passes through in the default mode,
  // and is denied under unmatched=deny.
  assert.equal(evaluateCommandString("mycommand1 --parameter1=value1 && mycommand2 --anything", one, {}).status, "allowed");
  assert.equal(evaluateCommandString("mycommand1 --parameter1=value1 && mycommand2 --anything", one, { unmatched: "deny" }).status, "denied");
});

test("busybox, container exec, ssh and env -S payloads cannot bypass", () => {
  assert.equal(ev('busybox sh -c "mycommand --parameter=evil"').status, "denied");
  assert.equal(ev("busybox mycommand --parameter=evil").status, "denied");
  assert.equal(ev("docker exec c1 mycommand --parameter=evil").status, "denied");
  assert.equal(ev("docker exec c1 mycommand --parameter=value1").status, "allowed");
  assert.equal(ev("kubectl exec pod1 -- mycommand --parameter=evil").status, "denied");
  assert.equal(ev("ssh host mycommand --parameter=evil").status, "denied");
  assert.equal(ev("ssh host mycommand --parameter=value1").status, "allowed");
  assert.equal(ev('env -S "mycommand --parameter=evil"').status, "denied");
  assert.equal(ev("f() { mycommand --parameter=evil; }; f").status, "denied");
  assert.equal(ev("if true; then mycommand --parameter=evil; fi").status, "denied");
});

test("rtk-wrapped invocations cannot bypass (RTK rewrite plugin compatibility)", () => {
  assert.equal(ev("rtk mycommand --parameter=evil").status, "denied");
  assert.equal(ev("rtk mycommand --parameter=value1").status, "allowed");
  assert.equal(ev("rtk --ultra-compact mycommand --parameter=evil").status, "denied");
  assert.equal(ev("rtk proxy mycommand --parameter=evil").status, "denied");
  assert.equal(ev("/usr/local/bin/rtk mycommand --parameter=evil").status, "denied");
  assert.equal(ev("rtk read somefile").status, "unguarded");
});

test("dynamic arguments to a guarded command are denied", () => {
  assert.equal(ev("mycommand $FILE --parameter=value1").status, "denied");
  assert.equal(ev("mycommand --parameter=$VALUE").status, "denied");
  assert.equal(ev("mycommand --parameter=*").status, "denied");
});

test("-- terminator does not satisfy a required flag", () => {
  assert.equal(ev("mycommand -- --parameter=value1").status, "denied");
});

test("unguarded commands pass through by default; unmatched=deny blocks them", () => {
  assert.equal(ev("ls -la").status, "unguarded");
  assert.equal(ev("ls -la", { unmatched: "deny" }).status, "denied");
  assert.equal(ev("mycommand --parameter=value1 && ls -la", { unmatched: "deny" }).status, "denied");
});

test("split-form pattern requires split form", () => {
  const g = [compilePatternGuard("mycommand * --parameter value1")];
  assert.equal(evaluateCommandString("mycommand --parameter value1", g, {}).status, "allowed");
  assert.equal(evaluateCommandString("mycommand --parameter=value1", g, {}).status, "denied");
  assert.equal(evaluateCommandString("mycommand --parameter other", g, {}).status, "denied");
});

test("glob tokens inside a token match one argument", () => {
  const g = [compilePatternGuard("mycommand --output=*")];
  assert.equal(evaluateCommandString("mycommand --output=report.txt", g, {}).status, "allowed");
  assert.equal(evaluateCommandString("mycommand --output other", g, {}).status, "denied");
});

test("compile errors: wildcard head and conflicting required values", () => {
  assert.throws(() => compilePatternGuard("* --parameter=value1"), /literal command/);
  assert.throws(() => compilePatternGuard("mycommand --mode=a * --mode=b"), /conflicting/);
});

test("explicit guard objects support denyTokens, denyFlags, repeatableFlags", () => {
  const g = [compileExplicitGuard({
    pattern: "mycommand * --tag=a * --parameter=value1 *",
    denyTokens: ["--force"],
    denyFlags: ["output"],
    repeatableFlags: ["tag"],
  })];
  assert.equal(evaluateCommandString("mycommand --tag=a --tag=a --parameter=value1", g, {}).status, "allowed");
  assert.equal(evaluateCommandString("mycommand --tag=a --parameter=value1 --force", g, {}).status, "denied");
  assert.equal(evaluateCommandString("mycommand --tag=a --parameter=value1 --output=x", g, {}).status, "denied");
});

test("pinned executable guard resolves the real binary", async () => {
  const { mkdtempSync, writeFileSync, chmodSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-test-"));
  const exe = join(dir, "mycommand");
  writeFileSync(exe, "#!/bin/sh\nexit 0\n");
  chmodSync(exe, 0o755);
  const g = [compileExplicitGuard({ pattern: "mycommand * --parameter=value1", executable: exe })];
  assert.equal(evaluateCommandString(`${exe} --parameter=value1`, g, {}).status, "allowed");
  const other = join(dir, "other");
  writeFileSync(other, "#!/bin/sh\nexit 0\n");
  chmodSync(other, 0o755);
  // a different binary file named mycommand elsewhere must not pass the pin
  const dir2 = mkdtempSync(join(tmpdir(), "sub-sandbox-test2-"));
  const impostor = join(dir2, "mycommand");
  writeFileSync(impostor, "#!/bin/sh\nexit 0\n");
  chmodSync(impostor, 0o755);
  const v = evaluateCommandString(`${impostor} --parameter=value1`, g, {});
  assert.equal(v.status, "denied");
  assert.ok(v.reasons.some((r) => r.code === "executable_mismatch"));
});

test("pattern tokenization handles quotes, escapes, and unterminated quotes", () => {
  assert.deepEqual(tokenizePattern(`a 'b c' "d\\"e" f\\ g`), [
    { text: "a", quoted: false },
    { text: "b c", quoted: true },
    { text: 'd"e', quoted: true },
    { text: "f g", quoted: true },
  ]);
  assert.deepEqual(tokenizePattern(" \t\n"), []);
  assert.throws(() => tokenizePattern("cmd 'open"), /unterminated single quote/);
  assert.throws(() => tokenizePattern('cmd "open'), /unterminated double quote/);
});

test("pattern compilation accepts duplicate equal flags and repeatable flags", () => {
  const duplicate = compilePatternGuard("mycommand --mode=a --mode=a");
  assert.equal(duplicate.requiredFlags.length, 1);
  const direct = buildGuard({
    command: "mycommand",
    segments: [{ type: "token", raw: "--tag=x", glob: false }],
    repeatableFlags: ["--tag"],
  });
  assert.equal(direct.requiredFlags[0].repeatable, true);
});

test("compile errors reject invalid explicit guards and matchers", () => {
  assert.throws(() => compileExplicitGuard(null), /string or object/);
  assert.throws(() => compileExplicitGuard({}), /requires a pattern or an argv matcher/);
  assert.throws(() => compileExplicitGuard({ pattern: "mycommand *", command: "other" }), /does not match/);

  const slash = compileExplicitGuard({ pattern: "mycommand *", command: "/usr/bin/mycommand" });
  assert.equal(slash.command, "/usr/bin/mycommand");
  assert.equal(slash.commandBase, "mycommand");

  assert.throws(() => compileExplicitGuard({ argv: { exact: ["x"] } }), /requires a command/);
  const argvGuard = compileExplicitGuard({ argv: { prefix: ["--x"] }, command: "mycommand" });
  assert.equal(argvGuard.commandBase, "mycommand");
  assert.throws(() => compileExplicitGuard({ pattern: "mycommand *", executable: "relative/bin" }), /absolute path/);
  assert.throws(() => compileExplicitGuard({ pattern: "mycommand *", sha256: "abc" }), /64 hex/);

  const hashed = compileExplicitGuard({ pattern: "mycommand *", sha256: "A".repeat(64), repeatableFlags: ["--tag"] });
  assert.equal(hashed.sha256, "a".repeat(64));
  assert.throws(() => matcherToSegments({ weird: true }), /unsupported argv matcher/);
  assert.deepEqual(matcherToSegments({ contains: [] }), [{ type: "any" }]);
});

test("boolean required flags reject values", () => {
  const g = [compilePatternGuard("mycommand --verbose *")];
  assert.equal(evaluateCommandString("mycommand --verbose", g, {}).status, "allowed");
  const bad = evaluateCommandString("mycommand --verbose=1", g, {});
  assert.equal(bad.status, "denied");
  assert.ok(bad.reasons.some((r) => r.code === "conflicting_flag_value"));
});

test("resolveExecutablePath reports missing binaries", () => {
  assert.deepEqual(
    resolveExecutablePath("definitely-not-a-real-command-xyz", process.cwd(), { PATH: "" }),
    { path: null, exists: false },
  );
});

test("exec -a spoof is denied when it names a different binary", () => {
  const g = [compilePatternGuard("evil *")];
  const r = evaluateCommandString("exec -a mycommand /tmp/evil x", g, {});
  assert.equal(r.status, "denied");
  assert.ok(r.reasons.some((x) => x.code === "argv0_spoof"));
});

test("pinned executable sha256 checks match, mismatch, and unreadable targets", async () => {
  const { mkdtempSync, writeFileSync, chmodSync, mkdirSync } = await import("node:fs");
  const { createHash } = await import("node:crypto");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-sha-"));
  const exe = join(dir, "mycommand");
  const body = "#!/bin/sh\nexit 0\n";
  writeFileSync(exe, body);
  chmodSync(exe, 0o755);
  const digest = createHash("sha256").update(body).digest("hex");

  const good = [compileExplicitGuard({ pattern: "mycommand *", executable: exe, sha256: digest })];
  assert.equal(evaluateCommandString(`${exe} --x`, good, {}).status, "allowed");

  const bad = [compileExplicitGuard({ pattern: "mycommand *", executable: exe, sha256: "0".repeat(64) })];
  const mismatch = evaluateCommandString(`${exe} --x`, bad, {});
  assert.equal(mismatch.status, "denied");
  assert.ok(mismatch.reasons.some((r) => r.code === "executable_sha256_mismatch"));

  const dirExe = join(dir, "dirbin");
  mkdirSync(dirExe);
  const unreadable = [compileExplicitGuard({ pattern: "dirbin *", executable: dirExe, sha256: digest })];
  const failed = evaluateCommandString(`${dirExe} --x`, unreadable, {});
  assert.equal(failed.status, "denied");
  assert.ok(failed.reasons.some((r) => r.code === "executable_sha256_mismatch" && /could not hash/.test(r.message)));
});

test("dynamic command names fail closed when guarded commands are referenced", () => {
  const g = [compilePatternGuard("mycommand * --parameter=value1")];
  const mentioned = evaluateCommandString("$CMD mycommand", g, {});
  assert.equal(mentioned.status, "denied");
  assert.ok(mentioned.reasons.some((r) => r.code === "unverifiable_argv0"));

  const dynamicBase = [compilePatternGuard("$CMD *")];
  const dynamicGuarded = evaluateCommandString("$CMD --parameter=value1", dynamicBase, {});
  assert.equal(dynamicGuarded.status, "denied");
  assert.ok(dynamicGuarded.reasons.some((r) => r.code === "unverifiable_argv0"));
});

test("unparseable shell input and unparseable substitution assignments fail closed", () => {
  const g = [compilePatternGuard("mycommand * --parameter=value1")];
  const guarded = evaluateCommandString("mycommand 'unterminated", g, {});
  assert.equal(guarded.status, "denied");
  assert.ok(guarded.reasons.some((r) => r.code === "unparseable"));

  const ignored = evaluateCommandString("echo 'unterminated", g, {});
  assert.equal(ignored.status, "unguarded");
  assert.ok(ignored.reasons.some((r) => r.code === "unparseable_ignored"));

  const sub = evaluateCommandString("echo $(echo ${BAD)", g, {});
  assert.equal(sub.status, "denied");
  assert.ok(sub.reasons.some((r) => r.code === "unparseable_substitution"));

  const empty = evaluateCommandString("bash -c", g, {});
  assert.equal(empty.status, "denied");
  assert.ok(empty.reasons.some((r) => r.code === "opaque_payload"));

  const deep = evaluateCommandString(`${"eval ".repeat(14)}mycommand --parameter=value1`, g, {});
  assert.equal(deep.status, "denied");
  assert.ok(deep.reasons.some((r) => r.code === "recursion_limit"));
});

test("ssh dynamic payloads are evaluated or passed through by guarded-word mention", () => {
  const g = [compilePatternGuard("mycommand * --parameter=value1")];
  const denied = evaluateCommandString('ssh host "$CMD mycommand --parameter=value1"', g, {});
  assert.equal(denied.status, "denied");
  assert.ok(denied.reasons.some((r) => r.code === "opaque_dynamic_payload"));

  const unguarded = evaluateCommandString('ssh host "$REMOTE_CMD"', g, {});
  assert.equal(unguarded.status, "unguarded");
});

test("sourced files are verified when literal and fail closed otherwise", async () => {
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const dir = mkdtempSync(join(tmpdir(), "sub-sandbox-source-"));
  const g = [compilePatternGuard("mycommand * --parameter=value1")];

  const badFile = join(dir, "mycommand-bad.sh");
  writeFileSync(badFile, "mycommand --parameter=evil\n");
  const denied = evaluateCommandString(`source ${badFile}`, g, { cwd: dir });
  assert.equal(denied.status, "denied");

  const safeFile = join(dir, "mycommand-safe.sh");
  writeFileSync(safeFile, "echo hello\n");
  const safe = evaluateCommandString(`source ${safeFile}`, g, { cwd: dir });
  assert.equal(safe.status, "unguarded");

  const missing = evaluateCommandString(`source ${join(dir, "mycommand-missing.sh")}`, g, { cwd: dir });
  assert.equal(missing.status, "denied");
  assert.ok(missing.reasons.some((r) => r.code === "opaque_source"));

  const dynamic = evaluateCommandString("source $FILE", g, { cwd: dir });
  assert.equal(dynamic.status, "denied");
  assert.ok(dynamic.reasons.some((r) => r.code === "opaque_source"));
});

test("exec forms without guarded mentions pass through unguarded", () => {
  const g = [compilePatternGuard("mycommand * --parameter=value1")];
  assert.equal(evaluateCommandString("ssh host echo hello", g, {}).status, "unguarded");
  assert.equal(evaluateCommandString("python3 -c \"print('hello')\"", g, {}).status, "unguarded");
  assert.equal(evaluateCommandString("node -e \"console.log(1)\"", g, {}).status, "unguarded");
  assert.equal(evaluateCommandString("source ./plain.sh", g, {}).status, "unguarded");
});

test("formatWhy renders unguarded text and JSON", () => {
  const v = evaluateCommandString("ls", [], {});
  const text = formatWhy("ls", v);
  assert.match(text, /ALLOWED \(unguarded\)/);
  assert.match(text, /no guard covers this command/);
  const json = JSON.parse(formatWhy("ls", v, { json: true }));
  assert.equal(json.status, "allowed");
  assert.equal(json.guarded, false);
});
