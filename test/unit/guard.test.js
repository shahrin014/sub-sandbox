import { test } from "node:test";
import assert from "node:assert/strict";
import { compileExplicitGuard, compilePatternGuard, evaluateCommandString } from "../../src/guard.js";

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
