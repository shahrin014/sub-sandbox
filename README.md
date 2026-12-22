# sub-sandbox

An OpenCode plugin that works as a guard/sandbox for agent shell commands,
for situations where you cannot control the environment your agent runs in
but you can install a plugin.

OpenCode permission globs are weak guards: an allow rule like
`"mycommand * --parameter=value1"` only checks that the command string
*contains* `--parameter=value1`. It does not stop
`mycommand --parameter=value1 --parameter=evil`, path variants
(`/usr/bin/mycommand`), wrappers (`sudo`/`env`/`timeout`), or smuggling
(`sh -c 'mycommand --parameter=evil'`, `$(mycommand --parameter=evil)`).

sub-sandbox compiles those globs into strict CLI guards, enforces them inside
OpenCode (a guard denial cannot be approved past), explains every decision
with a `nono why`-style check, and exports the guards as a
[nono](https://nono.sh) profile so the same policy can be enforced by the
kernel sandbox when the agent is launched with `nono run`.

sub-sandbox covers **guarding CLI commands** and **HTTP method policies**
derived from annotated `webfetch` permissions. You do not need a nono
profile to use the CLI guards. OpenCode shell permissions and plugin option
guards compile into CLI guards on their own. Filesystem policy is outside
sub-sandbox, and general network policy follows OpenCode and host policy
until you supply a nono profile, which sub-sandbox passes through and
exports alongside the command guards for `nono run`. The one network
exception is the method policy compiled from `webfetch` annotations (see
"HTTP method permissions" below), which sub-sandbox exports as endpoint
rules for nono's network proxy.

For a walkthrough of the enforcement layers and call paths, see [docs/design.md](docs/design.md). For a feature to code and test index, see [docs/feature-map.md](docs/feature-map.md).

## Features

1. **Glob → strict CLI guard.** `"mycommand * --parameter=value1"` becomes a
   guard that requires `--parameter=value1`: present, exactly that value, in
   exactly that form. Conflicting values, duplicates, split-vs-`=`
   form confusion, and abbreviated long flags (`--para=...`) are denied.
   Exported to nono as a `command_policies` invocation policy with
   `default: "deny"` and a `contains: ["--parameter=value1"]` allow rule
   (plus a deny rule for the split form).

2. **No bypassing a guarded command.** Every subcommand of a compound shell
   invocation is checked, including ones hidden in:

   - path variants (`/usr/bin/mycommand`, `./mycommand`, `~/bin/mycommand`, quoted names)
   - wrappers (`env`, `sudo`, `command`, `exec` incl. `exec -a` spoofing, `nice`, `nohup`, `timeout`, `stdbuf`, `ionice`, `setsid`, `xargs`, `busybox`)
   - shells and interpreters (`sh -c`, `bash -lc`, `eval`, `env -S`, `ssh host ...`, `docker/podman exec`, `kubectl exec`; `python -c`/`node -e`/… payloads that mention a guarded command)
   - substitutions and nested shells (`$(...)`, backticks, `(...)`, `<(...)`, function bodies, `if`/`while` bodies)
   - dangerous environment prefixes (`LD_PRELOAD=...`, `PATH=...`, `PYTHONPATH=...`, `NODE_OPTIONS=...`, …)
   - dynamic arguments (`mycommand $FILE --parameter=value1`, `--parameter=*`) whose real value cannot be verified statically
   - the `--` terminator used to hide a required flag in positional position

   Unparseable shell that mentions a guarded command fails closed.
   Optional executable pinning (`executable` path and `sha256`) defeats
   PATH or symlink substitution of the guarded binary itself.

   **Standard alias mechanism for shell scripts.** Guarded commands are
   also *replaced by an alias*: the plugin materializes a shim directory
   with one executable wrapper per guarded command and prepends it to
   `PATH` through the shell hooks (v2 `shell.create.before`, v1
   `shell.env`). When any process — including a command invoked from
   inside an arbitrary shell script — resolves the command through PATH,
   the wrapper checks the final argv with the same `why` guard engine and
   only then invokes the intended binary (exit 126 when denied). Shell
   script contents are never read, parsed, or evaluated; the alias does
   the check at call time. Direct command lines still get the parser
   checks above as a second layer.

   The alias runner is `bin/shim.js`, stored with the compiled guard
   config in a private temp directory and invoked by the wrapper with the
   runtime's absolute path. The wrapper only passes the shared config path,
   the original command name, and argv; executable resolution, denial
   handling, and spawning live in the runner.

   **Single policy engine, shared runtime.** Guard compilation and
   `evaluateGuardTokens()` verdict decisions live in one policy engine.
   `evaluateCommandString()` is the command-string input adapter (shell
   parsing plus nested and compound detection) and `evaluateArgv()` is the
   final-argv adapter. The plugin constructs one immutable runtime context
   per startup with the compiled guards, unmatched mode, working directory,
   misconfiguration state, errors and warnings, reporter, and shim
   instance. Host-neutral handlers in `src/hooks.js` adapt V2 and V1 events
   into that runtime, and `src/verdict.js` formats and records denials for
   hooks and the alias runner consistently.

3. **`why` check.** `sub_sandbox_why` tool inside OpenCode, or the CLI:

   ```console
   $ sub-sandbox why --guard="mycommand * --parameter=value1" --command="mycommand --parameter=evil"
   DENIED  mycommand --parameter=evil
     [pattern_mismatch] arguments do not match guard pattern "mycommand * --parameter=value1" (got: mycommand --parameter=evil)
     [conflicting_flag_value] --parameter must equal "value1", found "evil"
     guard: mycommand * --parameter=value1  (plugin options)
   $ echo $?
   1
   ```

   `--json` gives machine-readable output (status, reasons, subcommands),
   like `nono why --json`.

4. **Profiles follow the nono profile definition.** A profile file is a
   nono profile: `extends`, `meta`, `filesystem`, `network`,
   `command_policies`, … all pass through to the exported profile
   unchanged. Guards can be authored in the profile itself
   (`command_policies.commands.<name>.from.session.invocation_policy`
   allow/deny rules — the plugin enforces them too), as OpenCode
   permission globs, as plugin-option patterns, or in an
   `x-sub-sandbox` extension block (stripped again on export, so the
   exported file stays valid for `nono profile validate`). See
   [examples/profile.json](examples/profile.json).

5. **HTTP method permissions.** A block comment of the exact form
   `/* method: { GET: "allow", POST: "deny" } */` inside, or immediately
   before, a `webfetch` permission object compiles the object's URL
   resource into a nono `network.allow_domain` entry with an
   `endpoint_policy` (explicit allow/deny rules per method, `default`
   deny). Unlisted methods default to deny, and nono evaluates the rules
   deny → allow → default. `sub-sandbox why-http --method POST --url <url>`
   (or the `sub_sandbox_why_http` tool) explains a method decision
   without making a request. See "HTTP method permissions" below.

## Install

Local plugin (from a checkout of this repo), OpenCode 2.x:

```jsonc
// opencode.jsonc
{
  "plugins": ["./path/to/sub-sandbox"]
}
```

OpenCode 1.x (same entrypoint; the plugin supports both plugin APIs):

```jsonc
// opencode.json
{
  "plugin": [
    ["./path/to/sub-sandbox", { "guards": ["mycommand * --parameter=value1"] }]
  ]
}
```

Or drop it under `.opencode/plugins/sub-sandbox/` (2.x) or
`.opencode/plugin/` (1.x) in a project. No runtime dependencies; Node ≥ 18
for the CLI and tests (OpenCode loads the plugin with Bun). On 1.x the
guard hook is enforced via `tool.execute.before`; the `sub_sandbox_*` tools
are registered when the V1 tool helper resolves, and the CLI below covers
`why`/`export` regardless.

## Configure

Guards come from three additive sources. Global OpenCode config files are read from `$OPENCODE_CONFIG_DIR` when set, otherwise `$XDG_CONFIG_HOME/opencode`, otherwise `$HOME/.config/opencode`.

```jsonc
{
  "permissions": [
    // (a) OpenCode allow rules are tightened into guards automatically
    { "action": "shell", "resource": "mycommand * --parameter=value1", "effect": "allow" },
    { "action": "shell", "resource": "gh issue list *", "effect": "allow" }
  ],
  "plugins": [
    {
      "package": "./path/to/sub-sandbox",
      "options": {
        // (b) a nono-shaped profile file
        "profile": "./sub-sandbox.profile.json",
        // (c) explicit guard patterns / objects
        "guards": [
          "mycommand * --parameter=value1",
          {
            "pattern": "deploy * --env=staging *",
            "executable": "/usr/local/bin/deploy",
            "denyTokens": ["--force"],
            "denyFlags": ["output"],
            "repeatableFlags": ["tag"]
          }
        ],
        // commands not covered by any guard:
        //   "allow" = pass through to OpenCode permissions (default)
        //   "deny"  = full allowlist; unmatched shell commands are denied
        "unmatched": "allow",
        // set false to stop compiling guards from opencode permissions
        "fromPermissions": true
      }
    }
  ]
}
```

`profile` is optional. Standard OpenCode shell permissions and
`options.guards` work without a nono profile. Filesystem and network access
follows OpenCode and host policy unless you supply a nono profile and run
under nono.

With `unmatched: "allow"` (the default) the plugin polices only the commands
it guards — everything else is still governed by OpenCode's own permissions.
With `"deny"` it becomes a full allowlist sandbox: you must guard every
routine command (`git status *`, `ls *`, …) or the agent cannot run it.

Misconfiguration (bad guard, missing profile) fails **closed**: shell
commands are denied with a `[sub-sandbox] misconfigured` message instead of
silently running unguarded.

### Pattern semantics

A pattern is tokenized like a shell command line. The first token is the
command (a literal name or path; wildcards there are rejected). The rest are
ordered segments:

| Pattern token            | Meaning                                                                 |
|--------------------------|-------------------------------------------------------------------------|
| `*`                      | zero or more arguments (position matters: trailing literal = last arg)  |
| `--parameter=value1`     | mandatory flag with mandatory value, `=` form only                      |
| `--parameter value1`     | mandatory flag, split form only                                         |
| `--flag`                 | mandatory boolean flag (a `--flag=value` occurrence conflicts)          |
| `--output=*`, `foo?bar`  | within-token glob, matched against a single argument                    |
| `'--flag=*'` (quoted)    | literal token, no glob meaning                                          |

Beyond segment matching, the guard enforces parameter discipline that a
glob cannot express: a required flag must occur **exactly once** (unless
listed in `repeatableFlags`) with exactly the required value; a second
occurrence in any form — `--parameter=evil`, `--parameter evil`,
`--para=evil` — is a conflict and denies the invocation.

Note the positional strictness: `"mycommand * --parameter=value1"` requires
the flag to be the **last** argument, exactly as the glob does. Write
`"mycommand * --parameter=value1 *"` if trailing arguments are allowed.

### HTTP method permissions

Ordinary OpenCode permission handling ignores comments. sub-sandbox is the
exception: it deliberately reads and validates one annotation form as
policy input. The annotation attaches to the permission object it sits
inside, or to the permission object immediately following it in the
`permissions` array (per-agent `permissions` arrays work the same way):

```jsonc
{
  "permissions": [
    { "action": "webfetch", "resource": "*", "effect": "deny" },
    {
      "action": "webfetch",
      "resource": "https://api.example.com/v1/**",
      "effect": "allow"
      /* method: { GET: "allow", POST: "deny" } */
    }
  ]
}
```

Rules of the annotation:

- The annotated object must have `"action": "webfetch"`, `"effect":
  "allow"`, and an `http(s)` URL resource. Method names are normalized to
  uppercase; values are `"allow"` or `"deny"`; methods absent from the map
  default to deny. One annotation per permission object.
- URL resources decompose into a domain plus a path pattern. Standard
  hosts, whole-label wildcard hosts (`*.example.com`,
  `jenkins.*.ci.example.com`), whole-segment `*` path segments, and a
  trailing `**` segment (zero or more segments) are supported. Ports,
  userinfo, queries, fragments, partial-segment globs, and hosts that
  would broaden past the written resource are configuration errors.
- Orphaned, duplicate, misplaced (outside a `permissions` array),
  non-`webfetch`, non-`allow`, or malformed annotations are configuration
  errors. Misconfiguration fails closed, the same way a broken guard
  configuration does. A restriction is never dropped silently.
- The regular OpenCode permission still governs access to the `webfetch`
  tool. The annotation does not change that decision inside OpenCode;
  OpenCode's built-in fetch issues GET requests.

Export compiles the annotation into a nono endpoint policy:

```json
{
  "network": {
    "allow_domain": [
      {
        "domain": "api.example.com",
        "endpoint_policy": {
          "deny": [{ "method": "POST", "path": "/v1/**" }],
          "allow": [{ "method": "GET", "path": "/v1/**" }],
          "default": { "decision": "deny" }
        }
      }
    ]
  }
}
```

Policies for one domain merge into a single entry; the same method with
opposite decisions on the same domain and path is a configuration error,
and deny precedence covers overlapping paths. Against a base profile, a
plain domain entry for a generated domain is replaced by the restricted
entry, an `endpoints` entry converts to `endpoint_policy` allow rules, and
an existing `endpoint_policy` entry unions with the generated rules
(default tightened to deny). An entry carrying both `endpoints` and
`endpoint_policy` is an export error.

Enforcement against clients other than OpenCode's fetch — `curl`, `wget`,
scripts, absolute executable paths — is nono's network proxy work: run the
agent under `nono run` with the exported profile and network filtering
enabled, and direct egress and proxy-bypass attempts stay inside the
proxy boundary. The plugin's PATH alias cannot see network traffic.
Without nono, the annotation contributes an explanation (`why-http`) and
an exported profile, and OpenCode permissions still decide the `webfetch`
tool call.

Query a method decision without making a request:

```console
$ sub-sandbox why-http --method POST --url https://api.example.com/v1/items
DENIED  POST https://api.example.com/v1/items
  [http_method_denied] POST is denied for /v1/items on api.example.com by the annotated policy for https://api.example.com/v1/**
$ sub-sandbox why-http --method GET --url https://api.example.com/v1/items
ALLOWED  GET https://api.example.com/v1/items
  [http_method_allowed] GET is allowed for /v1/items on api.example.com by the annotated policy for https://api.example.com/v1/**
```

Exit codes mirror `why`: `0` allowed or unguarded, `1` denied, `2` usage
or configuration error. `why-http` loads annotated permissions from
`opencode.json(c)` by default (pass `--from-permissions=false` to opt
out); `export` includes the compiled entries with
`--from-permissions=true`. For comparison, `nono why --host <url>`
evaluates as GET only and accepts no method, so non-GET explanations go
through `why-http`. Validate an exported profile with
`nono profile validate <path>`.

## Export to nono

```console
$ sub-sandbox export --profile=./sub-sandbox.profile.json --out=~/.config/nono/profiles/ci-agent.json
$ nono profile validate ~/.config/nono/profiles/ci-agent.json
$ nono run --profile ci-agent -- my-agent
```

For the canonical example the exported invocation policy is:

```json
{
  "command_policies": {
    "commands": {
      "mycommand": {
        "from": {
          "session": {
            "sandbox": {},
            "invocation_policy": {
              "default": "deny",
              "allow": [
                { "argv": { "contains": ["--parameter=value1"] },
                  "reason": "sub-sandbox guard: mycommand * --parameter=value1 (approximated ...)" }
              ],
              "deny": [
                { "argv": { "contains": ["--parameter"] },
                  "reason": "sub-sandbox: --parameter must use --parameter=value1 form" }
              ]
            }
          }
        }
      }
    }
  }
}
```

### Export fidelity (honest limits)

nono argv matchers are single literal sequences (`exact` / `prefix` /
`contains`); they cannot express "segment A *and later* segment B", globs
inside a token, duplicate/abbreviation checks, or end-position. The
exporter therefore picks a sound approximation per guard — preferring the
literal run that carries a mandatory `--flag=value` — and records every
dropped constraint in the rule `reason` and in export notes (stderr / the
`withNotes` tool option). The plugin-side guard always enforces the full
pattern; under `nono run` the exported profile is defense in depth, and
the command sandbox (`sandbox`, `can_use`) still governs what the command
itself may do.

One framing difference to know when comparing `why` outputs: for a command
with no entry under `command_policies.commands`, `nono why` answers
denied/`command_not_policy_controlled` — it is answering the mediated-edge
query. At runtime nono executes unlisted commands unmediated under the
session sandbox (its profile guide: "Commands that are not mediated by
this command policy continue to use the session sandbox's network
policy"), which matches sub-sandbox's default pass-through for unguarded
commands. The plugin therefore follows nono's runtime semantics; only the
`why`-query answer for unlisted commands differs, as noted in the
scenario tables.

These divergences are pinned as executable scenarios in
`test/scenarios/nono-scenarios.js`: standard permissions in, expected
nono JSON (`test/unit/nono-translation.test.js`), then the exported
JSON's allow/deny behavior per argv case under both nono's evaluation
order and the plugin's stricter guard (`test/unit/nono-behavior.test.js`),
and finally against the real binary via `nono why`
(`test/integration/nono-binary.test.js`, gated on `NONO_BIN`). The three
canonical configurations are covered: allow `--parameter=value1` + deny
`--parameter=value2`; allow `--parameter=value1` + blanket deny
(default deny); deny `--parameter=value1` + blanket allow (default
allow). Nothing ever executes the guarded command — `why` verdicts only.

## Tools inside OpenCode

| Tool                         | What it does                                                                 |
|------------------------------|------------------------------------------------------------------------------|
| `sub_sandbox_why`            | Check a command line against the guards (allowed/denied + reasons, optional JSON). Never executes anything. |
| `sub_sandbox_why_http`       | Check an HTTP method + URL against the annotated webfetch method policies (allowed/denied/unguarded + reasons, optional JSON). Makes no request. |
| `sub_sandbox_export_nono`    | Return the compiled guards as nono profile JSON. Read-only.                  |
| `sub_sandbox_guards`         | List compiled guards, sources, warnings, and configuration errors.           |

## CLI

```console
sub-sandbox why --profile=<path> [--guard=<pattern>]... [--unmatched=allow|deny] [--json] (--command=<cmdline> | -- <argv...>)
sub-sandbox why-http --method=<method> --url=<url> [--json] [--from-permissions=true|false]
sub-sandbox export [--profile=<path>] [--guard=<pattern>]... [--name=<profile-name>] [--out=<path>] [--from-permissions=true]
sub-sandbox guards [--profile=<path>] [--guard=<pattern>]...
sub-sandbox report [--session=<id>] [--latest] [--json] [--dir=<path>]
```

`why` and `why-http` exit codes mirror `nono why`: `0` allowed, `1` denied, `2` usage/config error. `report` exits `0` with a report and `1` when no matching session report exists. The CLI loads only `--profile`/`--guard` sources by default; add `--from-permissions=true` to also tighten the `opencode.json(c)` in the current directory. `why-http` loads annotated permissions from `opencode.json(c)` unless `--from-permissions=false` is given, since annotations are its only policy source.

## Session reports

The plugin records blocked guarded commands under the active OpenCode config directory:

```text
<active config dir>/.sub-sandbox/audit/<session-id>/
  audit-events.ndjson
  session.json
```

The active config directory follows `$OPENCODE_CONFIG_DIR`, then `$XDG_CONFIG_HOME/opencode`, then `$HOME/.config/opencode`. `audit-events.ndjson` is append-only and receives hook denials and alias denials from `bin/shim.js` as they occur. `session.json` is written when a session is deleted or the plugin shuts down. V2 listens for `session.execution.succeeded`, `session.execution.failed`, `session.execution.interrupted`, and `session.deleted`; V1 listens for `session.idle`, `session.status` idle, `session.deleted`, and `dispose`.

Reporting is configured in plugin options:

```jsonc
{
  "sessionReport": {
    "enabled": true,
    "dir": "./.sub-sandbox-reports",
    "emit": "file",
    "emitOn": ["session", "shutdown"],
    "redactArgs": true,
    "maxCommandLength": 240
  }
}
```

`emit` accepts `file`, `stderr`, or `file+stderr`. `emitOn` accepts `turn`, `session`, and `shutdown`. Common secret-bearing flags, environment assignments, `Authorization` headers, and URL userinfo are redacted by default. Report write failures log a warning and never change a guard decision. Query reports with `sub-sandbox report`; it reads `session.json` for finalized sessions and folds `audit-events.ndjson` for live or unfinalized sessions.

## Security model and limitations

- The plugin enforces at OpenCode's permission layer (`permission.evaluate`,
  which can turn allow/ask into deny — guard denials cannot be clicked
  through) plus the shell tool's `execute.before` hook as a second layer.
  It is a guard, not a kernel sandbox: an agent that escapes OpenCode's
  tools entirely (another channel, a rogue MCP server with host exec) is
  not governed by it. Run the agent under `nono run` with the exported
  profile for kernel-level enforcement.
- Removing or disabling the plugin removes the guard. Treat plugin/config
  changes like policy changes.
- Commands the plugin does not guard are out of scope under the default
  `unmatched: "allow"` mode. Guarded commands called from inside shell
  scripts are covered by the PATH alias; script files are not inspected.
  Alias coverage requires resolving the command through the PATH injected
  by the shell hook: a script that bypasses PATH (absolute path, or
  overriding `PATH`/using `env -i`) is not intercepted by the alias.
  Inline code payloads (`-c`/`-e`) that mention a guarded command are
  denied as unverifiable.
- The shell parser covers POSIX-style `sh`/`bash`/`zsh` command lines
  (quotes, substitutions, heredocs, wrappers, control-flow keywords). It is
  conservative — unreachable branches are checked too — but exotic syntax
  it cannot parse fails closed only when a guarded command is mentioned.
  PowerShell gets best-effort treatment for simple forms.
- A guarded command's *own* subprocesses (a pager, an editor flag that
  shells out) are governed by the nono command sandbox's `can_use` and
  filesystem policy when running under nono, not by the CLI guard. Use
  `denyTokens`/`denyFlags` for flags that hand off to other programs.
- Command matching is case-sensitive (POSIX). Paths are normalized
  (`./x`, `~/x`, `$HOME/x`, backslashes) before comparison.
- HTTP method annotations are consumed by sub-sandbox alone: OpenCode
  proper ignores the comment, and the annotation changes no `webfetch`
  tool decision inside OpenCode. Method enforcement against `curl`,
  `wget`, scripts, and absolute executable paths requires running the
  agent under `nono run` with the exported profile and network filtering
  enabled; inside that boundary nono's proxy mediates every client.
  `why-http` explains the compiled policy in either environment,
  including non-GET methods that `nono why --host` cannot express.

## Development

```console
npm test               # core unit tests — the default gate (no network, no binaries)
npm run test:integration   # only in environments that permit spawning servers/subprocesses
npm install            # once, for the coverage reporter's dev dependency
npm run coverage       # unit tests with a text summary and browsable HTML report
npm run build:pages    # assemble docs + coverage report into _site/ (after coverage)
```

`npm run coverage` runs the unit and integration suites under c8, writes an annotated HTML report to `coverage/index.html` along with a terminal summary, and enforces 100% statement, line, and function coverage across `src/` and `bin/`. Gated real-binary suites skip locally when their binaries are not configured; CI installs pinned nono and runs the pinned OpenCode 1.x and 2.x container images with a musl Node runtime mounted for shim wrappers, exporting `NONO_BIN`/`OPENCODE_BIN` so those suites run there. The coverage command requires Node 20.19+ or 22.12+ (the CLI and tests themselves require Node ≥ 18), and integration subprocesses must be permitted by the environment. CI runs it and uploads the report as the `coverage-html` artifact on each check run.

The `pages` workflow builds the documentation site from `README.md` and `docs/`, with the coverage report under `/coverage/` and a Tests page (`/tests.html`) generated from the test files — every test name organized into feature chapters with summaries, a contents list, and source links on GitHub when the build provides them — then deploys `_site/` to GitHub Pages. Preview it locally with `npm run coverage && npm run build:pages` and open `_site/index.html`. GitHub Pages must be enabled with GitHub Actions as the source in the repository settings.

Tests are split by level. Integration suites boot real binaries and
must only be run where the environment permits spawning servers (see
AGENTS.md); they skip cleanly when their binaries are not configured:

- `test/unit/` — core features in isolation: shell parsing, guard
  compilation/evaluation (Features 1–2), nono export/import translation
  (Features 1 and 4), HTTP annotation parsing, URL decomposition, and
  method evaluation (Feature 5), guard-config loading (options, profiles,
  OpenCode permissions), JSONC parsing, and runtime architecture
  parity/handoff/reporting tests.
- `test/integration/` — the plugin as OpenCode sees it: host-simulated
  V1/V2 hook and tool flows (including guard denials at the `ask` layer
  and export→re-import round trips), the CLI as a subprocess, plus two
  gated real-binary suites that skip unless their binary is pointed to:
  `NONO_BIN=/path/to/nono` (exported profile validated by real nono,
  `nono why` verdicts compared, exported HTTP `endpoint_policy` profile
  validated with GET `nono why --host` checks) and
  `OPENCODE_BIN=/path/to/opencode`
  (boots `opencode serve` in a temp project, drives the 1.x or 2.x shell
  endpoint, and proves a violating command never reaches the stub binary).

Layout:

- `src/shell.js` — shell scanner, wrapper unwrapping, exec-form classification
- `src/guard.js` — pattern compilation, shared guard verdict engine, adapters, `why` rendering
- `src/runtime.js` — immutable runtime context, evaluation, denial, PATH injection, and disposal
- `src/hooks.js` — host-neutral shell hook handlers and host registration adapter
- `src/verdict.js` — shared verdict denial messages and report/error helpers
- `src/nono.js` — guard ↔ nono profile translation both ways, including
  HTTP endpoint policy merging at export
- `src/http.js` — method annotation parsing, URL resource decomposition,
  compiled policy merging and evaluation, `why-http` rendering
- `src/config.js` — loading guards from options, profiles, and OpenCode
  permissions, including annotated webfetch HTTP policies
- `src/paths.js` — active OpenCode config directory resolution
- `src/report.js` — session denial event log and report summaries
- `src/jsonc.js` — JSONC parser for `opencode.json(c)` / profiles
- `src/index.js` — the OpenCode plugin (V2 `setup` + V1 `server` hooks/tools)
- `src/shims.js` — PATH alias/shim directory generation (standard shell-script guard)
- `bin/shim.js` — the alias runner: checks guards, resolves the binary, then invokes it
- `bin/sub-sandbox.js` — the `why`/`why-http`/`export`/`guards`/`report` CLI
- `test/unit/` — core guard/shell/nono/config/runtime architecture tests
- `test/integration/` — plugin-host, alias/shim script execution, CLI, and
  gated real-binary tests
- `examples/profile.json` — example nono-shaped profile with guards

Status: CLI-command guards plus HTTP method policies compiled from
annotated `webfetch` permissions. Filesystem policy is outside
sub-sandbox. When a nono profile is supplied, sub-sandbox passes its
filesystem, network, and command sandbox sections through to the exported
profile, merging generated endpoint policies into `network.allow_domain`
where a domain matches.
