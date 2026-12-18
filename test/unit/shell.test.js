import { test } from "node:test";
import assert from "node:assert/strict";
import {
  classifyExec,
  parseShell,
  resolveSimpleCommand,
  tokenText,
} from "../../src/shell.js";

const vals = (cmd) => cmd.tokens.map(tokenText);

test("splits compound commands and strips redirects", () => {
  const { commands } = parseShell("mycommand a b > out.txt 2>&1 && echo done; ls | wc -l");
  assert.equal(commands.length, 4);
  assert.deepEqual(vals(commands[0]), ["mycommand", "a", "b"]);
  assert.equal(commands[0].redirects.length, 2);
  assert.deepEqual(vals(commands[1]), ["echo", "done"]);
});

test("quotes and escapes produce literal token values", () => {
  const { commands } = parseShell(`mycommand "--parameter=value1" 'x y' a\\ b`);
  assert.deepEqual(vals(commands[0]), ["mycommand", "--parameter=value1", "x y", "a b"]);
  assert.equal(commands[0].tokens[2].dynamic, false);
});

test("expansions and globs are dynamic; $HOME is expanded", () => {
  const env = { HOME: "/home/tester" };
  const { commands } = parseShell("mycommand $FILE ${OTHER} --parameter=$VAL *", env);
  assert.equal(commands[0].tokens[1].dynamic, true);
  assert.equal(commands[0].tokens[3].dynamic, true);
  assert.equal(commands[0].tokens[4].dynamic, true);
  const h = parseShell("cat ~/x $HOME/y", env);
  assert.equal(h.commands[0].tokens[1].value, "/home/tester/x");
  assert.equal(h.commands[0].tokens[1].dynamic, false);
});

test("command substitution and subshells contribute nested commands", () => {
  const { commands } = parseShell("echo $(innercmd --x) && (subcmd --y)");
  const all = commands.map((c) => vals(c).join(" "));
  assert.ok(all.includes("innercmd --x"), JSON.stringify(all));
  assert.ok(all.includes("subcmd --y"), JSON.stringify(all));
});

test("heredoc bodies are not parsed as commands", () => {
  const src = "cat <<EOF\nmycommand --parameter=evil\nEOF\n";
  const { commands } = parseShell(src);
  assert.equal(commands.length, 1);
  assert.deepEqual(vals(commands[0]), ["cat"]);
});

test("unterminated constructs raise ShellParseError", () => {
  assert.throws(() => parseShell("echo 'unterminated"), /unterminated/);
  assert.throws(() => parseShell("echo $(unterminated"), /unterminated/);
});

test("wrapper unwrapping: env, sudo, timeout, command", () => {
  const env = { HOME: "/h" };
  const r1 = resolveSimpleCommand(parseShell("sudo env FOO=1 timeout 5 mycommand --x", env).commands[0].tokens);
  assert.equal(tokenText(r1.argv[0]), "mycommand");
  assert.deepEqual(r1.wrappers, ["sudo", "env", "timeout"]);
  assert.ok(r1.envAssigns.some((e) => e.name === "FOO"));

  const r2 = resolveSimpleCommand(parseShell("command -p mycommand --x", env).commands[0].tokens);
  assert.equal(tokenText(r2.argv[0]), "mycommand");

  const r3 = resolveSimpleCommand(parseShell("FOO=bar mycommand --x", env).commands[0].tokens);
  assert.equal(r3.envAssigns[0].name, "FOO");
});

test("exec -a spoofed name is captured", () => {
  const r = resolveSimpleCommand(parseShell("exec -a mycommand /tmp/evil --x").commands[0].tokens);
  assert.equal(r.spoofedName, "mycommand");
  assert.equal(tokenText(r.argv[0]), "/tmp/evil");
});

test("classifyExec detects shell -c, eval, interpreter, ssh payloads", () => {
  const env = { HOME: "/h" };
  const sh = classifyExec(parseShell(`bash -lc "mycommand --x"`).commands[0].tokens);
  assert.equal(sh.kind, "shell-c");
  assert.equal(tokenText(sh.payloadTokens[0]), "mycommand --x");

  const ev = classifyExec(parseShell("eval mycommand --x").commands[0].tokens);
  assert.equal(ev.kind, "eval");

  const py = classifyExec(parseShell(`python3 -c "import os; os.system('x')"`).commands[0].tokens);
  assert.equal(py.kind, "interpreter");

  const ssh = classifyExec(parseShell("ssh host mycommand --x").commands[0].tokens);
  assert.equal(ssh.kind, "ssh");
});
