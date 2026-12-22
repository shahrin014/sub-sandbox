# sub-sandbox design

sub-sandbox turns OpenCode shell permission globs into strict CLI guards. It enforces those guards inside OpenCode, explains every decision with `why` output, and exports the same policy as a nono profile for kernel-level enforcement. This document explains the parts and the call paths. See [feature-map.md](feature-map.md) for the feature to code and test index.

## Scope and terms

sub-sandbox guards CLI commands and compiles HTTP method policies from annotated `webfetch` permissions. It works from OpenCode shell permissions and plugin option guards without a nono profile. Filesystem limits and general network limits are outside sub-sandbox: they follow OpenCode and host policy when no nono profile is configured. When you supply a nono profile, its filesystem, workdir, command sandbox, and unrelated network sections pass through export for nono to enforce under `nono run`; generated HTTP endpoint policies merge into `network.allow_domain` where a domain matches.

A guard is a compiled allow or deny rule for one command. A guard declares ordered argument segments, required flags, denied tokens, denied flags, and optional executable pinning. A guarded command is any command with at least one compiled guard. The unmatched mode decides what happens to commands with no guard. The default is `allow`, which leaves unguarded commands to OpenCode permissions. `deny` turns the guard set into a full allowlist.

A verdict has one of three statuses. `allowed` means at least one guard matched and every check passed. `denied` means a guard check failed or the configuration is broken. `unguarded` means no guard covers the command and unmatched behavior allows it.

Legend:

- Yellow: configuration and inputs.
- Blue: host and guard processing.
- Orange: decision nodes.
- Green: allowed execution.
- Red: denied outcomes.
- Gray: unguarded or out-of-coverage paths.
- Purple: PATH alias components.
- Cyan: nono and kernel policy.

## System overview

```mermaid
flowchart LR
  subgraph Inputs["Configuration sources"]
    PERM["opencode.json and opencode.jsonc shell permissions"]
    HTTPM["webfetch method annotations in opencode configs"]
    OPTS["plugin options.guards"]
    PROFILE["profile command_policies session rules"]
    EXT["profile x-sub-sandbox block"]
  end

  PERM --> LOAD["loadGuardConfig()"]
  HTTPM --> LOAD
  OPTS --> LOAD
  PROFILE --> LOAD
  EXT --> LOAD

  LOAD --> STATE["Compiled guards, HTTP method policies, unmatched mode, warnings, errors"]

  STATE --> RUNTIME["createRuntime(): immutable runtime context"]
  STATE --> EVAL["evaluateCommandString() adapter"]
  STATE --> ARGVADAPTER["evaluateArgv() adapter"]
  STATE --> EXPORT["exportNonoProfile()"]

  RUNTIME --> HOOKS["registerShellHooks() host-neutral handlers"]
  RUNTIME --> SHIMS["materializeShims() and runtime.injectShims()"]
  RUNTIME --> TOOLS["sub_sandbox_why and sub_sandbox_why_http tools"]
  RUNTIME --> REPORT["runtime.deny() via verdict helpers"]

  HOOKS --> V2P["V2 permission.evaluate"]
  HOOKS --> V2T["V2 tool.execute.before"]
  HOOKS --> V2S["V2 shell.create.before"]
  HOOKS --> V1T["V1 tool.execute.before"]
  HOOKS --> V1E["V1 shell.env"]

  EVAL --> CLI["sub-sandbox why"]
  EVAL --> CORE["evaluateGuardTokens() shared policy engine"]
  ARGVADAPTER --> CORE

  SHIMS --> PATH["Shim directory prepended to PATH"]
  SHIMS --> ARGV["bin/shim.js evaluateArgv() at call time"]
  ARGV --> ARGVADAPTER
  ARGV --> REPORT

  V2P --> REPORT
  V2T --> REPORT
  V2S --> REPORT
  V1T --> REPORT

  EXPORT --> NONO["nono profile command_policies and network endpoint_policy"]

  classDef input fill:#fef9c3,stroke:#a16207,stroke-width:1.5px,color:#422006
  classDef process fill:#dbeafe,stroke:#1d4ed8,stroke-width:1.5px,color:#172554
  classDef alias fill:#f3e8ff,stroke:#6b21a8,stroke-width:1.5px,color:#2e1065
  classDef nono fill:#cffafe,stroke:#0e7490,stroke-width:1.5px,color:#083344

  class PERM,HTTPM,OPTS,PROFILE,EXT input
  class LOAD,STATE,RUNTIME,HOOKS,EVAL,ARGVADAPTER,V2P,V2T,V2S,V1T,V1E,CLI,TOOLS,CORE,REPORT process
  class SHIMS,PATH,ARGV alias
  class EXPORT,NONO nono

  style Inputs fill:#fffbeb,stroke:#a16207,color:#422006
```

The plugin loads configuration once at startup through `createRuntime(options, cwd, env)` in `src/runtime.js`. The runtime is an immutable context with compiled guards, unmatched mode, working directory, misconfiguration state, errors and warnings, reporter, and shim instance. Its public surface is `evaluateCommand()`, `evaluateArgv()`, `evaluateHttp()`, `deny()`, `injectShims()`, and `dispose()`. The runtime state also carries the compiled HTTP method policies used by `evaluateHttp()` and by export. Host hooks and read-only tools evaluate against that same context, and the alias runner reads a serialized copy of the guards and unmatched mode from its temporary config file.

The policy model has one compiler, one verdict engine in `evaluateGuardTokens()`, and two input adapters. `evaluateCommandString()` parses shell syntax and detects nested or compound commands. `evaluateArgv()` validates the exact runtime command and arguments. Both delegate guard matching, executable checks, and deny/allow decisions to the shared engine.

## Configuration loading

`loadGuardConfig()` in `src/config.js` merges three additive sources. Global OpenCode config files come from `activeOpenCodeConfigDir()` in `src/paths.js`, which resolves `OPENCODE_CONFIG_DIR` when set, then `$XDG_CONFIG_HOME/opencode`, then `$HOME/.config/opencode`.

1. Profile files listed in `options.profile`. `profileToGuards()` reads session `invocation_policy` rules into allow and deny guards through `guardFromPolicyRule()`. `extensionToGuards()` reads the `x-sub-sandbox` block. The extension key is stripped again on export.
2. Plugin option entries in `options.guards`. Entries are guard pattern strings or explicit guard objects.
3. OpenCode shell permission rules found in global and ancestor `opencode.json` and `opencode.jsonc` files. Last matching rule wins for identical resources, and each effective allow or deny resource becomes a guard. `fromPermissions: false` disables this source. The same files carry HTTP policies: `extractHttpPolicies()` in `src/config.js` reads method annotations from `parseJsoncWithAnnotations()` results and compiles each annotated `webfetch` allow rule into a domain-and-path method policy.

A broken profile, invalid explicit guard, or invalid unmatched mode adds to `errors`. `createRuntime()` marks the state `broken`; `runtime.evaluateCommand()` and `runtime.evaluateArgv()` deny every command with code `misconfigured`, and hook callbacks route the denial through `runtime.deny()`. Invalid permissions produce warnings and are skipped instead of breaking the whole state. Method annotation problems are errors instead: an orphaned, duplicate, misplaced, malformed, or mis-scoped annotation, an unsupported URL form, or conflicting decisions for one method on one domain and path marks the state broken so a restriction is never dropped silently.

## Guard evaluation pipeline

`evaluateCommandString()` in `src/guard.js` is the command-string input adapter for hooks, the CLI, and the tools. `parseShell()` in `src/shell.js` splits the command line into simple commands. The parser handles quotes, substitutions, heredocs, wrappers, and control-flow keywords. It is conservative: unreachable branches are still checked. The adapter resolves each subcommand and passes its tokens to `evaluateGuardTokens()` in `src/guard.js`, which owns deny-first ordering, guard matching, executable pinning, required-flag checks, deny rules, and the unmatched default. `evaluateArgv()` is the second input adapter and uses the same engine for the exact argv received by the alias runner.

```mermaid
flowchart TD
  IN["Command string"] --> PARSE["parseShell()"]
  PARSE -->|"parse error, nested, or mentions a guarded command"| DENY["DENIED"]
  PARSE -->|"parse error, no guarded command mentioned"| UNGUARDED["UNGUARDED"]
  PARSE --> SUBS["Each simple command"]

  SUBS --> UNWRAP["resolveSimpleCommand(): unwrap wrappers, collect env assignments"]
  UNWRAP --> CLASSIFY{"Exec form?"}

  CLASSIFY -->|"sh -c, bash -lc, eval, env -S"| RECURSE["Evaluate payload recursively"]
  CLASSIFY -->|"ssh, docker exec, kubectl exec"| RECURSE
  CLASSIFY -->|"python -c, node -e, interpreter payload"| MENTION{"Payload mentions a guarded command?"}
  MENTION -->|"yes"| DENY
  MENTION -->|"no"| UNGUARDED
  CLASSIFY -->|"source"| SOURCE{"Literal file readable?"}
  SOURCE -->|"yes, evaluate contents"| RECURSE
  SOURCE -->|"no"| DENY

  CLASSIFY -->|"normal command"| DENYGUARD{"Deny guard matches?"}
  DENYGUARD -->|"yes"| DENY
  DENYGUARD -->|"no"| HASALLOW{"Allow guards for command?"}

  HASALLOW -->|"no"| UNMATCHED{"unmatched mode deny?"}
  UNMATCHED -->|"yes"| DENY
  UNMATCHED -->|"no"| UNGUARDED

  HASALLOW -->|"yes"| CHECKS["Segments, required flags, deny rules, executable pin"]
  CHECKS -->|"all pass"| ALLOW["ALLOWED"]
  CHECKS -->|"any failure"| DENY

  classDef input fill:#fef9c3,stroke:#a16207,stroke-width:1.5px,color:#422006
  classDef process fill:#dbeafe,stroke:#1d4ed8,stroke-width:1.5px,color:#172554
  classDef decision fill:#ffedd5,stroke:#c2410c,stroke-width:1.5px,color:#431407
  classDef allow fill:#dcfce7,stroke:#166534,stroke-width:1.5px,color:#052e16
  classDef deny fill:#fee2e2,stroke:#991b1b,stroke-width:1.5px,color:#450a0a
  classDef unguarded fill:#f1f5f9,stroke:#475569,stroke-width:1.5px,color:#0f172a

  class IN input
  class PARSE,SUBS,UNWRAP,RECURSE,CHECKS process
  class CLASSIFY,MENTION,SOURCE,DENYGUARD,HASALLOW,UNMATCHED decision
  class ALLOW allow
  class DENY deny
  class UNGUARDED unguarded
```

The status combines subcommand verdicts. One denied subcommand makes the whole command line denied. Otherwise any guarded subcommand makes the line allowed. A line with no guarded subcommand is unguarded.

### Why guards are stricter than globs

A permission glob like `mycommand * --parameter=value1` only asks whether a string contains a matching token. The compiled guard adds these checks.

| Check | Effect |
|---|---|
| Ordered segments with position | A trailing literal must be the last argument, as the glob reads. |
| Required flag form | `--parameter=value1` allows only the `=` form. `--parameter value1` allows only the split form. |
| Required flag value | Another value fails with `conflicting_flag_value`. |
| Required flag count | A second occurrence fails with `duplicate_flag`, unless the flag is listed in `repeatableFlags`. |
| Abbreviated long flags | `--para=value1` fails with `abbreviated_flag`. |
| The `--` terminator | Flags after `--` are positional and do not satisfy a required flag. |
| Dynamic arguments | Expansions, substitutions, and globs in a guarded command fail with `dynamic_argument`. |
| Dangerous environment | `LD_PRELOAD`, `PATH`, `PYTHONPATH`, `NODE_OPTIONS`, and similar assignments fail. |
| Wrappers and compound commands | `sudo`, `env`, `timeout`, `xargs`, subshells, command substitutions, and nested shells are unwrapped and checked. |
| Opaque payloads | Inline interpreter code that mentions a guarded command, dynamic shell payloads, and dynamic argv0 values fail closed. |
| Executable pinning | `executable` and `sha256` compare the resolved real binary, not the command name. |

Path variants are normalized before the command base is matched. `/usr/bin/mycommand`, `./mycommand`, `~/bin/mycommand`, backslashes, and quoted names resolve to the same guard.

## Enforcement layers in OpenCode

### OpenCode 2.x

`setupV2()` constructs the runtime and registers three enforcement layers and four read-only tools. Host-specific registration callbacks feed `registerShellHooks()` in `src/hooks.js`, which supplies the shared handlers. Each handler adapts the host event into `runtime.evaluateCommand()` and routes denials through `runtime.deny()`.

The permission layer runs first. `permission.evaluate` denies violating shell resources. A guard denial cannot be approved past in the OpenCode prompt because the hook changes the effect to `deny`.

The tool layer runs next. `tool.execute.before` sees the raw shell tool input and evaluates the full command string again. This catches compound commands whose subcommands were split before the permission layer, such as `cd /tmp && mycommand --parameter=evil`.

The shell creation layer runs last. `shell.create.before` covers direct session-shell calls that bypass the other two hooks on V2. It also calls `runtime.injectShims()` to prepend the shim directory to `event.env.PATH` for every shell it creates.

```mermaid
%%{init: {"themeVariables": {"noteBkgColor": "#fef9c3", "noteBorderColor": "#a16207", "noteTextColor": "#422006"}}}%%
sequenceDiagram
    box rgb(241,245,249) Caller
        actor Agent
    end
    box rgb(219,234,254) OpenCode host
        participant OC as OpenCode
    end
    box rgb(224,231,255) sub-sandbox plugin
        participant SB as sub-sandbox
    end
    box rgb(248,250,252) Shell
        participant SH as Shell process
    end
    box rgb(243,232,255) PATH alias
        participant Alias as PATH wrapper
    end
    box rgb(220,252,231) Intended binary
        participant Bin as Real binary
    end

    Agent->>OC: shell tool call
    OC->>SB: permission.evaluate
    alt guard denies
        SB-->>OC: effect = deny
        OC-->>Agent: blocked before approval
    else passes or unguarded
        OC->>SB: tool.execute.before
        alt guard denies
            SB-->>OC: throw Error
            OC-->>Agent: blocked before shell creation
        else passes
            OC->>SB: shell.create.before
            SB->>SB: runtime.evaluateCommand(), inject shim directory into PATH
            alt guard denies
                SB-->>OC: throw Error
            else passes
                OC->>SH: spawn shell with injected PATH
                SH->>Alias: script resolves guarded command through PATH
                Alias->>Bin: allowed invocation
            end
        end
    end
```

### Session shell commands with `!`

A `!` command in an OpenCode session is a direct session-shell call. In the V2 API it arrives through the session shell endpoint, for example `POST /api/session/{id}/shell`. This path bypasses `permission.evaluate` and `tool.execute.before`, so `shell.create.before` is the enforcement point. It evaluates the command string and injects the alias `PATH` before OpenCode spawns the shell.

```mermaid
%%{init: {"themeVariables": {"noteBkgColor": "#fef9c3", "noteBorderColor": "#a16207", "noteTextColor": "#422006"}}}%%
sequenceDiagram
    box rgb(241,245,249) Caller
        actor User
    end
    box rgb(219,234,254) OpenCode host
        participant SESSION as OpenCode session shell
    end
    box rgb(224,231,255) sub-sandbox plugin
        participant SB as sub-sandbox
    end
    box rgb(248,250,252) Shell
        participant SH as Shell process
    end

    User->>SESSION: ! mycommand --parameter=evil
    Note over SESSION,SB: V2 direct session-shell call bypasses permission and tool hooks
    SESSION->>SB: shell.create.before(command, env)
    SB->>SB: runtime.evaluateCommand(command)
    alt denied
        SB-->>SESSION: throw Error
        SESSION-->>User: command blocked before spawn
    else allowed or unguarded
        SB-->>SESSION: env.PATH = shimDir + PATH
        SESSION->>SH: spawn shell
        SH-->>User: output
    end
```

On OpenCode 1.x the same `/session/:id/shell` endpoint reaches `tool.execute.before` in the tested host flow. The V1 `shell.env` hook injects the alias `PATH`. That flow is covered by `test/integration/opencode-binary.test.js` when `OPENCODE_BIN` is set. The same suite also drives the V2 `/api/session` and `/api/shell` endpoints against a real OpenCode 2.x server; CI runs it against the pinned 1.19.6 and 2.6.5 container images.

### OpenCode 1.x

`serverV1()` constructs the same runtime and registers `tool.execute.before` for enforcement and `shell.env` for `PATH` injection through `registerShellHooks()`. Its registration callbacks adapt the V1 hook shapes into the shared handlers. It has no permission evaluate equivalent. Custom `sub_sandbox_*` tools are registered only when `@opencode-ai/plugin` resolves, and enforcement never depends on that import. V1 and V2 share runtime construction, shim materialization, PATH injection, verdict evaluation, session reporting, and disposal.

```mermaid
flowchart LR
  CALL["V1 bash or shell tool call, or tested session shell endpoint"] --> BEFORE["tool.execute.before"]
  BEFORE -->|"denied"| BLOCK["throw Error"]
  BEFORE -->|"allowed or unguarded"| ENV["shell.env injects shim directory into PATH"]
  ENV --> RUN["Shell process"]

  classDef input fill:#fef9c3,stroke:#a16207,stroke-width:1.5px,color:#422006
  classDef process fill:#dbeafe,stroke:#1d4ed8,stroke-width:1.5px,color:#172554
  classDef deny fill:#fee2e2,stroke:#991b1b,stroke-width:1.5px,color:#450a0a
  classDef alias fill:#f3e8ff,stroke:#6b21a8,stroke-width:1.5px,color:#2e1065

  class CALL input
  class BEFORE,RUN process
  class BLOCK deny
  class ENV alias
```

## Denied commands inside shell scripts

Shell script files are never read, parsed, or evaluated. Instead, every guarded command name gets an executable wrapper in a private temporary shim directory. The plugin prepends that directory to `PATH` through `shell.create.before` on V2 or `shell.env` on V1. When a script resolves a guarded command through `PATH`, the shell executes the wrapper first.

The wrapper is a short `/bin/sh` script that only invokes the Node runtime with the shared config path, the original command name, and the original argv:

```sh
#!/bin/sh
exec '<runtime>' '<repo>/bin/shim.js' '<configPath>' '<command>' "$@"
```

`bin/shim.js` owns the alias behavioral logic. It reads the serialized `ShimRuntimeConfig` (`guards`, `unmatched`, `cwd`, `shimDir`, `report`), resolves the intended binary, and evaluates the final argv with `evaluateArgv()` in `src/guard.js`. Both `evaluateCommandString()` for direct command lines and `evaluateArgv()` for alias calls are thin input adapters over `evaluateGuardTokens()` in `src/guard.js`. The deny-first order and guard checks live in one place. Denial messages and report event fields come from the shared helpers in `src/verdict.js`; the shim converts the returned denial error into exit code 126.

```mermaid
%%{init: {"themeVariables": {"noteBkgColor": "#fef9c3", "noteBorderColor": "#a16207", "noteTextColor": "#422006"}}}%%
sequenceDiagram
    box rgb(241,245,249) Caller
        actor Agent
    end
    box rgb(219,234,254) OpenCode host
        participant OC as OpenCode
    end
    box rgb(224,231,255) sub-sandbox plugin
        participant SB as sub-sandbox
    end
    box rgb(248,250,252) Shell
        participant SH as sh process
    end
    box rgb(254,249,195) Script file
        participant SCRIPT as evil.sh
    end
    box rgb(243,232,255) PATH alias
        participant WRAP as PATH wrapper
        participant RUNNER as bin/shim.js
    end
    box rgb(220,252,231) Intended binary
        participant BIN as Real mycommand
    end

    Agent->>OC: bash evil.sh
    OC->>SB: hooks see only "bash evil.sh"
    Note over SB: Script contents are not inspected
    SB-->>OC: script invocation passes, PATH = shimDir + PATH
    OC->>SH: spawn sh evil.sh
    SH->>SCRIPT: execute script
    SCRIPT->>WRAP: mycommand --parameter=evil, resolved through PATH
    WRAP->>RUNNER: exec runtime bin/shim.js config.json mycommand --parameter=evil
    RUNNER->>RUNNER: evaluateArgv(command, args, guards)
    alt denied by allow guard or deny guard
        RUNNER-->>SCRIPT: stderr "[sub-sandbox] denied ...", exit 126
        Note over BIN: Binary is never spawned
    else allowed
        RUNNER->>BIN: spawnSync(realPath, args)
        BIN-->>SCRIPT: stdout and exit status
    end
```

A deny rule blocks a script invocation through the same wrapper. `materializeShims()` creates one wrapper for every `commandBase` found in any guard, including guards with `effect: "deny"`. `evaluateArgv()` checks deny guards before allow guards. When a deny guard matches, the runner prints the denial and exits 126 before resolving or spawning the real binary. In `test/integration/shims.test.js` a script calling a denied command leaves no marker from the stub binary.

The runner also handles these details.

- The wrapper invokes a Node/Bun runtime resolved by `resolveRuntimePath()`. Inside a compiled Bun executable such as OpenCode's bundled CLI, runtime resolution skips `process.execPath` and looks for `node` or `bun` on `PATH`.
- It resolves the real binary with the shim directory removed from `PATH`, so the wrapper cannot recurse into itself.
- It honors a guard's pinned `executable` string and reports that path to `evaluateArgv()` so executable and `sha256` checks compare the real binary.
- It uses the caller's current working directory, so a script that changes directory still reaches the intended binary in that directory.
- It returns exit code 126 on guard denial and 127 when the intended binary is missing or cannot spawn.
- It inherits stdin, stdout, and stderr for the intended binary, so interactive input, pipelines, shell redirection, and stream separation pass through unchanged. A denied alias writes only the guard message to stderr.
- A denied command in a compound script stops only that command. Later commands run unless the script checks the exit code. In the test fixture, running `echo before && mycommand --parameter=evil; exit 3` prints `before`, logs the denial, exits 3, and never calls the binary.

### Paths the alias does not cover

The alias intercepts only commands resolved through the injected `PATH`. These cases bypass it.

- A script that calls an absolute path such as `/usr/bin/mycommand`. The direct command string parser still catches that path when it appears on a guarded shell tool call, `!` line, or nested shell payload, but a script file's contents are not inspected.
- A script or child process that overwrites `PATH` or clears the environment with `env -i`. The alias directory is absent from the search path.
- A process that executes a binary without a shell `PATH` lookup, such as a program that calls `execve` with a fixed path.
- A command with no guard under `unmatched: "allow"`. Nothing wraps that name.
- A host that runs the command outside OpenCode hooks or with the plugin disabled.

Run the agent under `nono run` with an exported profile when the command needs kernel-level enforcement against these paths.

## Session reports

The plugin records blocked guarded commands under `<active config dir>/.sub-sandbox/audit/<session-id>/`. The active config directory uses the same resolver as configuration loading: `OPENCODE_CONFIG_DIR`, then `$XDG_CONFIG_HOME/opencode`, then `$HOME/.config/opencode`.

```mermaid
flowchart LR
  HOOK["Hook denial"] --> EVENTS["audit-events.ndjson"]
  ALIAS["bin/shim.js alias denial"] --> EVENTS
  EVENTS --> SUMMARY["session.json on session deletion or plugin cleanup"]
  EVENTS --> CLI["sub-sandbox report folds live log"]
  SUMMARY --> CLI
  HOOK --> EMIT["optional stderr summary"]
  EVENTS --> EMIT

  classDef process fill:#dbeafe,stroke:#1d4ed8,stroke-width:1.5px,color:#172554
  classDef input fill:#fef9c3,stroke:#a16207,stroke-width:1.5px,color:#422006
  classDef nono fill:#cffafe,stroke:#0e7490,stroke-width:1.5px,color:#083344
  class HOOK,ALIAS,EMIT process
  class EVENTS,SUMMARY,CLI input
```

Hook denials record `permission.evaluate`, `tool.execute.before`, or `shell.create.before` through `runtime.deny()`. The PATH alias records `alias` denials from `bin/shim.js` directly into the same append-only JSONL log. Both paths use the shared `verdictMessage()`, `recordVerdict()`, and `applyVerdict()` helpers in `src/verdict.js` and the shared reason extraction in `src/report.js`, so every layer records the same reason code, reason, command name, and guard metadata. Each event includes time, session ID, command, working directory, reason code, reason, and redacted command metadata. Reporting failures log a warning and never alter a guard decision.

V2 subscribes to session execution events and `session.deleted`; V1 handles `session.idle`, idle `session.status`, `session.deleted`, and `dispose`. Finalization writes `session.json` atomically for sessions with denials. `sub-sandbox report` reads finalized `session.json` files and folds `audit-events.ndjson` for live or unfinalized sessions. Options live under `sessionReport`: `enabled`, `dir`, `emit`, `emitOn`, `redactArgs`, and `maxCommandLength`.

## Export to nono

`exportNonoProfile()` in `src/nono.js` writes compiled guards into a nono profile. Each command gets one entry under `command_policies.commands.<name>`. The session `invocation_policy` gets `default: "deny"` when the command has any allow guard, and nono matchers for the guards. Profile sections such as `extends`, `meta`, `filesystem`, `network`, and per-command `sandbox` pass through unchanged. The `x-sub-sandbox` key is removed so the output validates as a nono profile. Compiled HTTP method policies merge into `network.allow_domain` through `applyHttpPoliciesToProfile()` in `src/http.js`: one `endpoint_policy` entry per domain, a plain base entry for the same domain replaced by the restricted entry, an `endpoints` base entry converted to allow rules, and an `endpoint_policy` base entry unioned with its default tightened to deny. A base entry with both forms, duplicate entries for one domain, or a malformed base rule produces export errors, and the CLI export exits `2` without writing a profile.

```mermaid
flowchart LR
  subgraph Plugin["Plugin and CLI"]
    G["Compiled guards"] --> EXP["exportNonoProfile()"]
    BASE["Base nono profile"] --> EXP
    EXP --> OUT["command_policies with default deny, allow rules, synthesized deny rules"]
  end

  OUT --> VALIDATE["nono profile validate"]
  OUT --> RUN["nono run --profile"]
  RUN --> KERNEL["Kernel sandbox and command policy"]

  PROFILE["Authored nono profile"] --> IMPORT["profileToGuards() via guardFromPolicyRule() and extensionToGuards()"]
  IMPORT --> G

  classDef input fill:#fef9c3,stroke:#a16207,stroke-width:1.5px,color:#422006
  classDef process fill:#dbeafe,stroke:#1d4ed8,stroke-width:1.5px,color:#172554
  classDef nono fill:#cffafe,stroke:#0e7490,stroke-width:1.5px,color:#083344

  class BASE,PROFILE input
  class G,EXP,IMPORT process
  class OUT,VALIDATE,RUN,KERNEL nono

  style Plugin fill:#eff6ff,stroke:#1d4ed8,color:#172554
```

nono argv matchers are single literal sequences: `exact`, `prefix`, or `contains`. They cannot express a middle `*`, a glob inside a token, duplicate or abbreviated flag checks, or end position. `guardToMatcher()` picks a sound approximation for each guard, preferring a literal run that carries a mandatory `--flag=value` token. Every dropped constraint is recorded in the rule `reason` and in export notes on stderr or through `withNotes`. The plugin guard remains the exact enforcement point. The exported profile adds defense in depth under `nono run`, and the command `sandbox` and `can_use` sections still govern what a command may do.

The import direction reads `session` allow rules into guards and deny rules into deny sequences. `guardFromPolicyRule()` converts each rule, including the fallback guard for a rule with no argv matcher. Non-session caller edges produce warnings because the plugin enforces only the session edge. A profile with `default: "allow"` converts only its deny rules, warns that its allow rules are redundant, and keeps the deny fallback that blocks all arguments when a deny rule has no matcher. At runtime nono executes unlisted commands unmediated under the session sandbox. The plugin follows that runtime behavior with `unmatched: "allow"`. `nono why` answers `command_not_policy_controlled` for unlisted commands because it reports the mediated-edge query, so that query answer differs from runtime behavior.

## HTTP method permissions

A `webfetch` permission object can carry one block-comment annotation of the form `/* method: { GET: "allow", POST: "deny" } */`, inside the object or immediately before it in a `permissions` array. Ordinary OpenCode handling ignores comments; sub-sandbox treats this exact form as policy input and validates it. The annotation scope is that one object: the object requires `"action": "webfetch"` and `"effect": "allow"`, and its resource requires an `http(s)` URL. Method names normalize to uppercase, values are `allow` or `deny`, and methods absent from the map default to deny. Prose comments, line comments, and a `method:` prefix without a following map stay ordinary comments.

`parseJsoncWithAnnotations()` in `src/jsonc.js` records each block comment with its target object: comments before an object are leading annotations for it, comments inside an object are inside annotations for it, and comments with no following object are orphans. `extractHttpPolicies()` in `src/config.js` accepts annotations only on objects inside a top-level or per-agent `permissions` array, compiles each resource with `compileHttpResource()` in `src/http.js`, and merges policies with `mergeHttpPolicies()`: policies for one domain and path union their method maps across objects and files, and one method with opposite decisions on one domain and path is a configuration error. Overlapping paths stay separate policies; deny precedence in `evaluateHttp()` and in nono's evaluation order resolves overlaps. Host and path forms that endpoint rules cannot express safely — ports, userinfo, queries, fragments, partial-segment globs, non-trailing `**`, partial-label or multi-wildcard hosts, and host wildcards broader than a two-label suffix — are configuration errors rather than widened patterns.

```mermaid
flowchart LR
  ANN["method annotation block comment"] --> PARSE["parseJsoncWithAnnotations()"]
  PARSE --> EXTRACT["extractHttpPolicies()"]
  EXTRACT --> MERGE["mergeHttpPolicies(): domain + path union"]
  MERGE --> EVAL["evaluateHttp(): why-http"]
  MERGE --> APPLY["applyHttpPoliciesToProfile()"]
  APPLY --> PROFILE["network.allow_domain endpoint_policy"]
  PROFILE --> PROXY["nono network proxy under nono run"]

  classDef input fill:#fef9c3,stroke:#a16207,stroke-width:1.5px,color:#422006
  classDef process fill:#dbeafe,stroke:#1d4ed8,stroke-width:1.5px,color:#172554
  classDef nono fill:#cffafe,stroke:#0e7490,stroke-width:1.5px,color:#083344

  class ANN input
  class PARSE,EXTRACT,MERGE,EVAL,APPLY process
  class PROFILE,PROXY nono
```

The compiled form matches nono's profile schema: a domain entry whose `endpoint_policy` carries explicit `deny` rules, explicit `allow` rules, and `default: { "decision": "deny" }`. An entry carries either `endpoints` or `endpoint_policy`, never both; the merge converts a base `endpoints` entry into allow rules when a generated policy targets the same domain. Evaluation mirrors nono's deny → allow → default order. A host with no annotated policy is unguarded in `why-http` output, a covered host with no matching path denies by the domain default, and a covered path denies unlisted methods by the policy default.

The trust boundary differs from CLI guards. Inside OpenCode alone, the annotation changes no `webfetch` tool decision: OpenCode permissions still govern the tool, and the built-in fetch issues GET requests. Enforcement against `curl`, `wget`, scripts, and absolute executable paths is nono's network proxy under `nono run` with network filtering enabled, where direct egress and proxy-bypass attempts remain inside the proxy. The PATH alias cannot see network traffic, so shell-script guarding plays no part in HTTP enforcement. `sub_sandbox_why_http` and `sub-sandbox why-http` explain method decisions in either environment; `nono why --host` evaluates as GET only, so non-GET explanations stay with `why-http`. The gated nono binary suite validates an exported `endpoint_policy` profile with real nono and compares GET `why --host` verdicts.

## Trust boundaries

```mermaid
flowchart TB
  subgraph PluginCoverage["Covered by the sub-sandbox plugin"]
    SHELLTOOL["Shell tool calls on V1 and V2"]
    BANG["Session shell commands such as !"]
    SCRIPTALIAS["Guarded commands resolved through the injected PATH, including from scripts"]
  end

  subgraph NonoCoverage["Covered by nono under nono run"]
    FSPOLICY["Filesystem and network policy"]
    CMDSANDBOX["Command sandbox and can_use checks"]
    EXPORTED["Exported invocation policy as defense in depth"]
    HTTPPROXY["HTTP endpoint_policy enforced by the network proxy for every client"]
  end

  subgraph Outside["Outside both layers"]
    DISABLED["Plugin disabled or removed"]
    BYPASS["Absolute path or PATH override inside a script"]
    HOSTEXEC["Host exec outside OpenCode, such as a rogue MCP server"]
    SUBPROC["Guarded command's own subprocesses"]
  end

  classDef process fill:#dbeafe,stroke:#1d4ed8,stroke-width:1.5px,color:#172554
  classDef nono fill:#cffafe,stroke:#0e7490,stroke-width:1.5px,color:#083344
  classDef outside fill:#ffffff,stroke:#475569,stroke-width:1.5px,stroke-dasharray:5 5,color:#0f172a

  class SHELLTOOL,BANG,SCRIPTALIAS process
  class FSPOLICY,CMDSANDBOX,EXPORTED,HTTPPROXY nono
  class DISABLED,BYPASS,HOSTEXEC,SUBPROC outside

  style PluginCoverage fill:#eff6ff,stroke:#1d4ed8,color:#172554
  style NonoCoverage fill:#ecfeff,stroke:#0e7490,color:#083344
  style Outside fill:#f8fafc,stroke:#475569,stroke-dasharray:5 5,color:#0f172a
```

A guarded command's own subprocesses need nono command policy or `denyTokens` and `denyFlags` when a flag hands work to another program. Removing or disabling the plugin removes the guard. Treat plugin and configuration changes as policy changes. HTTP method policies follow the proxy boundary: inside OpenCode alone they explain and export, and under `nono run` with network filtering enabled the proxy enforces them for every client.
