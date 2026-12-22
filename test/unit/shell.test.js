import { test } from "node:test";
import assert from "node:assert/strict";
import {
  basenameOf,
  classifyExec,
  expandHomePrefix,
  isNoExecBuiltin,
  normalizeCommandPath,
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

test("home expansion, path normalization, and builtin classification edge cases", () => {
  assert.deepEqual(expandHomePrefix(42), { value: 42, dynamic: true });
  assert.deepEqual(expandHomePrefix("~", {}), { value: "~", dynamic: true });
  assert.deepEqual(expandHomePrefix("~/x", {}), { value: "~/x", dynamic: true });
  assert.deepEqual(expandHomePrefix("$HOME", {}), { value: "$HOME", dynamic: true });
  assert.deepEqual(expandHomePrefix("$HOME/x", {}), { value: "$HOME/x", dynamic: true });
  assert.deepEqual(expandHomePrefix("${HOME}", {}), { value: "${HOME}", dynamic: true });
  assert.deepEqual(expandHomePrefix("${HOME}/x", {}), { value: "${HOME}/x", dynamic: true });
  assert.deepEqual(expandHomePrefix("$HOME/x", { HOME: "/h" }), { value: "/h/x", dynamic: false });
  assert.deepEqual(expandHomePrefix("${HOME}/x", { HOME: "/h" }), { value: "/h/x", dynamic: false });
  assert.deepEqual(expandHomePrefix("~", { HOME: "/h" }), { value: "/h", dynamic: false });
  assert.deepEqual(expandHomePrefix("plain", {}), { value: "plain", dynamic: false });

  assert.equal(basenameOf("dir\\sub/file"), "file");
  assert.equal(basenameOf("/"), "/");
  assert.equal(normalizeCommandPath("././bin/tool", { HOME: "/h" }), "bin/tool");
  assert.equal(isNoExecBuiltin([]), true);
  assert.equal(isNoExecBuiltin(parseShell("echo hi").commands[0].tokens), true);
  assert.equal(isNoExecBuiltin(parseShell("/bin/echo hi").commands[0].tokens), false);
});

test("ANSI-C quoting decodes escape sequences", () => {
  const cases = [
    ["\\n", "\n"], ["\\t", "\t"], ["\\r", "\r"], ["\\a", "\x07"],
    ["\\b", "\b"], ["\\e", "\x1b"], ["\\E", "\x1b"], ["\\f", "\f"],
    ["\\v", "\v"], ["\\\\", "\\"], ["\\'", "'"], ['\\"', '"'], ["\\?", "?"],
    ["\\x41", "A"], ["\\u0042", "B"], ["\\U00000043", "C"], ["\\101", "A"],
    ["\\q", "q"], ["\\x", "x"], ["\\u", "u"], ["\\U", "U"],
  ];
  for (const [raw, expected] of cases) {
    const { commands } = parseShell(`printf $'${raw}'`);
    assert.equal(commands[0].tokens[1].value, expected, raw);
  }
  assert.throws(() => parseShell("printf $'unterminated"), /unterminated \$'/);
});

test("locale strings, special parameters, trailing escapes, and comments", () => {
  const env = { HOME: "/home/u" };
  const loc = parseShell('printf $"hello $HOME \\"world\\""', env).commands[0];
  assert.equal(tokenText(loc.tokens[1]), 'hello /home/u "world"');
  assert.throws(() => parseShell('printf $"unterminated'), /unterminated \$"/);

  const special = parseShell("echo $@ $? $$ $1 $ -", env).commands[0];
  assert.deepEqual(vals({ tokens: special.tokens }), ["echo", "$@", "$?", "$$", "$1", "$", "-"]);
  assert.equal(special.tokens[1].dynamic, true);
  assert.equal(special.tokens[5].dynamic, false);

  const trailing = parseShell("echo x\\").commands[0];
  assert.deepEqual(vals(trailing), ["echo", "x"]);

  const commented = parseShell("# leading comment\nmycommand a # trailing\nls").commands;
  assert.deepEqual(commented.map((c) => vals(c)), [["mycommand", "a"], ["ls"]]);
});

test("double-quote escapes, backticks, and nested substitution quotes", () => {
  const { commands } = parseShell('echo "a\\"b" "line\\\ncontinued" "tick `inner --x`"');
  assert.deepEqual(vals(commands[0]), ["echo", 'a"b', "linecontinued", "tick \x00"]);
  assert.ok(commands.some((c) => vals(c).join(" ") === "inner --x"));

  const top = parseShell("echo `topcmd --y`");
  assert.ok(top.commands.some((c) => vals(c).join(" ") === "topcmd --y"));

  const nested = parseShell(`echo $(echo 'a)b' "c)d")`);
  assert.ok(nested.commands.some((c) => vals(c).join(" ") === "echo a)b c)d"));

  assert.throws(() => parseShell("echo $(echo 'unterminated)"), /unterminated single quote/);
  assert.throws(() => parseShell('echo $(echo "unterminated)'), /unterminated double quote/);
  assert.throws(() => parseShell("echo `unterminated"), /unterminated backtick/);
  assert.throws(() => parseShell('echo "unterminated'), /unterminated double quote/);
});

test("arithmetic expansion, nested parse failures, and process substitutions", () => {
  const arith = parseShell("echo $((1 + 2))").commands[0];
  assert.equal(arith.tokens[1].dynamic, true);

  const broken = parseShell("echo $(echo ${BAD)");
  assert.ok(broken.commands.some((c) => c.unparsed === "echo ${BAD"));

  const proc = parseShell("diff <(inner1 --x) >(inner2 --y)");
  assert.ok(proc.commands.some((c) => c.via === "process-substitution" && vals(c).join(" ") === "inner1 --x"));
  assert.ok(proc.commands.some((c) => c.via === "process-substitution" && vals(c).join(" ") === "inner2 --y"));
  assert.equal(proc.commands.find((c) => vals(c)[0] === "diff").tokens[1].dynamic, true);
});

test("combined redirections and heredoc tab stripping", () => {
  const red = parseShell("cmd &> out1 &>> out2");
  assert.deepEqual(red.commands[0].redirects.map((r) => r.op), ["&>", "&>>"]);

  const heredoc = parseShell("cat <<-EOF\n\tmycommand --evil\n\tEOF\nnext");
  assert.deepEqual(heredoc.commands.map((c) => vals(c)), [["cat"], ["next"]]);
});

test("wrapper option parsing covers nice, nohup, stdbuf, ionice, setsid, time, xargs, env, sudo", () => {
  const resolve = (src) => resolveSimpleCommand(parseShell(src).commands[0].tokens);
  assert.deepEqual(resolve("env -u FOO --unset=BAR -C /tmp mycommand --x").wrappers, ["env"]);
  assert.deepEqual(resolve("sudo -u root FOO=1 mycommand --x").wrappers, ["sudo"]);
  assert.equal(resolve("sudo FOO=1 mycommand --x").envAssigns[0].name, "FOO");
  assert.deepEqual(resolve("nice -n 5 mycommand --x").wrappers, ["nice"]);
  assert.deepEqual(resolve("nohup mycommand --x").wrappers, ["nohup"]);
  assert.deepEqual(resolve("stdbuf -o L mycommand --x").wrappers, ["stdbuf"]);
  assert.deepEqual(resolve("ionice -c 2 mycommand --x").wrappers, ["ionice"]);
  assert.deepEqual(resolve("setsid mycommand --x").wrappers, ["setsid"]);
  assert.deepEqual(resolve("time -p mycommand --x").wrappers, ["time"]);
  assert.deepEqual(resolve("xargs -n 1 mycommand --x").wrappers, ["xargs"]);
  assert.equal(resolve("env -- FOO=1 mycommand --x").envAssigns[0].name, "FOO");
});

test("exec classification covers attached shell payloads, containers, ssh flags, and interpreters", () => {
  const cls = (src) => classifyExec(parseShell(src).commands[0].tokens);

  const attached = cls("bash -cmycommand --x");
  assert.equal(attached.kind, "shell-c");
  assert.equal(tokenText(attached.payloadTokens[0]), "mycommand");

  const emptyShell = cls("bash -c");
  assert.equal(emptyShell.kind, "shell-c");
  assert.equal(emptyShell.payloadTokens.length, 0);

  assert.equal(cls("env FOO=1 mycommand"), null);
  const envSplit = cls(`env -S "mycommand --x"`);
  assert.equal(envSplit.kind, "env-split");

  assert.equal(cls("docker exec container"), null);
  const dockerFlags = cls("docker exec -u root container mycommand --x");
  assert.equal(dockerFlags.kind, "container-exec");
  assert.equal(tokenText(dockerFlags.payloadTokens[0]), "mycommand");

  const kubectl = cls("kubectl exec -n ns pod mycommand --x");
  assert.equal(kubectl.kind, "container-exec");
  assert.equal(tokenText(kubectl.payloadTokens[0]), "mycommand");
  assert.equal(cls("kubectl exec pod"), null);

  const sshFlags = cls("ssh -p 22 -- host mycommand --x");
  assert.equal(sshFlags.kind, "ssh");
  assert.equal(tokenText(sshFlags.payloadTokens[0]), "mycommand");
  assert.equal(cls("ssh host"), null);

  const nodeFlag = cls("node -pe 'console.log(1)'");
  assert.equal(nodeFlag.kind, "interpreter");
  const emptyPy = cls("python3 -c");
  assert.equal(emptyPy.kind, "interpreter");
  assert.equal(emptyPy.payloadTokens.length, 0);
  assert.equal(cls("ls -la"), null);
  assert.equal(cls("ssh"), null, "ssh without a host has no payload to classify");
  assert.equal(cls("python3 script.py"), null, "interpreter running a file has no inline payload");
});
