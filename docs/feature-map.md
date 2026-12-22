# sub-sandbox feature map

This document maps each feature to its source, entry points, tests, and call paths. It is a reference index. See [design.md](design.md) for the explanation, diagrams, and diagram color palette.

## Feature to code map

| Feature | Source and symbols | Entry points | Tests |
|---|---|---|---|
| Guard compilation, pattern segments, required flags, deny rules | `src/guard.js`: `compilePatternGuard()`, `compileExplicitGuard()`, `buildGuard()`, `deriveRequiredFlags()` | Config loading, CLI, profile import | `test/unit/guard.test.js` |
| Shell scanner, wrappers, compound commands, exec forms, dynamic tokens | `src/shell.js`: `parseShell()`, `resolveSimpleCommand()`, `classifyExec()`, `normalizeCommandPath()` | `evaluateCommandString()` | `test/unit/shell.test.js` |
| Command string evaluation, argv evaluation, and `why` rendering | `src/guard.js`: `evaluateCommandString()` and `evaluateArgv()` as thin input adapters, shared `evaluateGuardTokens()` policy engine, `formatWhy()`, `describeGuard()`. Nested exec forms use `evaluateNestedString()` and `prefixReasons()`. | Runtime, OpenCode hooks, CLI `why`, `sub_sandbox_why`, alias runner | `test/unit/guard.test.js`, `test/unit/shims.test.js`, `test/unit/architecture.test.js` |
| Runtime context | `src/runtime.js`: `createRuntime()`, `runtime.evaluateCommand()`, `runtime.evaluateArgv()`, `runtime.evaluateHttp()`, `runtime.deny()`, `runtime.injectShims()`, `runtime.dispose()`, `runtimeState()`, `attachRuntimeAbort()` | Plugin startup, hooks, tools, session reporting | `test/unit/architecture.test.js`, `test/integration/plugin.test.js` |
| Host-neutral shell hooks | `src/hooks.js`: `registerShellHooks()`, `createShellHookHandlers()`, `sessionIDFromShellEvent()` | V2 `setupV2()`, V1 `serverV1()` registration callbacks | `test/unit/architecture.test.js`, `test/integration/plugin.test.js` |
| Shared verdict denial and reporting | `src/verdict.js`: `verdictMessage()`, `recordVerdict()`, `applyVerdict()`. `src/report.js`: `verdictReportFields()`, `createReporter()`, `appendReportEvent()`. | `runtime.deny()`, hook handlers, `bin/shim.js`, session reports | `test/unit/architecture.test.js`, `test/unit/report.test.js`, `test/integration/shims.test.js` |
| OpenCode 2.x enforcement layers | `src/index.js`: `setupV2()`, `registerShellHooks()` registration callbacks, event-stream subscription; `src/runtime.js`: shared runtime, shims, reporting, disposal | `permission.evaluate`, `tool.execute.before`, `shell.create.before` | `test/integration/plugin.test.js` |
| OpenCode 1.x compatibility | `src/index.js`: `serverV1()`, `registerShellHooks()` registration callbacks, `event` hook; `src/runtime.js`: shared runtime, shims, reporting, disposal | `tool.execute.before`, `shell.env`, `dispose`, optional `sub_sandbox_*` tools | `test/integration/plugin.test.js`, `test/integration/opencode-binary.test.js` |
| Active OpenCode config directory resolution | `src/paths.js`: `activeOpenCodeConfigDir()` | Config loading, report path default | `test/unit/config.test.js`, `test/unit/report.test.js` |
| Read-only tools inside OpenCode | `src/index.js`: `whyContent()`, `whyHttpContent()`, `exportContent()`, `guardsContent()` | `sub_sandbox_why`, `sub_sandbox_why_http`, `sub_sandbox_export_nono`, `sub_sandbox_guards` | `test/integration/plugin.test.js` |
| PATH alias generation for shell scripts | `src/shims.js`: `materializeShims()`, `shimScript()`, `prependShimToPath()`, `resolveRuntimePath()`. The shared config is `{guards, unmatched, cwd, shimDir, report}`. | `runtime.injectShims()`, `setupV2()`, `serverV1()` | `test/unit/shims.test.js`, `test/unit/architecture.test.js`, `test/integration/shims.test.js` |
| Alias runner at command call time | `bin/shim.js`: `main()` using `evaluateArgv()` and shared `applyVerdict()` | Generated wrapper in shim directory | `test/unit/architecture.test.js`, `test/integration/shims.test.js` |
| Configuration loading and precedence | `src/config.js`: `loadGuardConfig()`, `opencodeConfigCandidates()`, `effectiveShellRules()`, `extractHttpPolicies()`, `annotatedPermissionObjects()`. `src/paths.js`: `activeOpenCodeConfigDir()`. | Plugin startup, CLI | `test/unit/config.test.js` |
| JSONC parsing for configs and profiles | `src/jsonc.js`: `parseJsonc()`, `parseJsoncWithAnnotations()` (block comments recorded as leading, inside, or orphan annotations per object) | `src/config.js` | `test/unit/jsonc.test.js` |
| HTTP method annotation parsing and URL compilation | `src/http.js`: `isMethodAnnotation()`, `parseMethodAnnotation()`, `normalizeHttpMethod()`, `compileHttpResource()`, `mergeHttpPolicies()`, `describeHttpPolicy()` | `loadGuardConfig()` via `extractHttpPolicies()` | `test/unit/http.test.js`, `test/unit/config.test.js`, `test/unit/jsonc.test.js` |
| HTTP method evaluation (`why-http`) | `src/http.js`: `evaluateHttp()`, `parseHttpRequestUrl()`, `httpPathMatches()`, `httpDomainMatches()`, `formatWhyHttp()`. `src/runtime.js`: `runtime.evaluateHttp()` | CLI `why-http`, `sub_sandbox_why_http` | `test/unit/http.test.js`, `test/integration/plugin.test.js`, `test/integration/cli.test.js` |
| Export to nono profile | `src/nono.js`: `exportNonoProfile()` (accepts `httpPolicies`), `guardToMatcher()`, `synthesizedDenies()`. `src/http.js`: `applyHttpPoliciesToProfile()` merges generated policies into `network.allow_domain` | CLI `export`, `sub_sandbox_export_nono` | `test/unit/nono.test.js`, `test/unit/http.test.js`, `test/unit/nono-translation.test.js` |
| Import from nono profile | `src/nono.js`: `profileToGuards()`, `guardFromPolicyRule()`, `denyRuleToSequence()`, `extensionToGuards()`, `matcherToSegments()` | `loadGuardConfig()` | `test/unit/nono.test.js`, `test/unit/nono-permutations.test.js` |
| Export behavior comparison against nono rules | `test/scenarios/nono-scenarios.js`, `test/scenarios/helpers.js` | Scenario tests | `test/unit/nono-behavior.test.js`, `test/integration/nono-binary.test.js` |
| Session reports | `src/report.js`: `createReporter()`, `appendReportEvent()`, `verdictReportFields()`, `summarizeEvents()`, `readSessionSummary()`, `formatReport()`, `defaultReportDir()`. `src/verdict.js` centralizes verdict messages and reporting for hooks and alias denials. `src/shims.js` and `bin/shim.js` carry alias report config. | Hook denials through `runtime.deny()`, alias denials, V1/V2 session events, plugin cleanup, CLI `report` | `test/unit/report.test.js`, `test/unit/architecture.test.js`, `test/integration/plugin.test.js`, `test/integration/shims.test.js`, `test/integration/cli.test.js` |
| CLI commands, repeated `--guard=` flags, reports, and exit codes | `bin/sub-sandbox.js`: `main()`, single-pass `parseArgs()` | `sub-sandbox why`, `sub-sandbox why-http`, `sub-sandbox export`, `sub-sandbox guards`, `sub-sandbox report` | `test/integration/cli.test.js` |
| Tests page (tests as documentation) | `scripts/test-catalog.mjs`: `TEST_AREAS` taxonomy, `collectTestCatalog()`, `organizeTestCatalog()`, `renderTestsMarkdown()` (contents, summary table, one chapter per area). `scripts/build-pages.mjs`: `addHeadingIds()`, `testSourceLink()`, `renderTestsPage()` | Pages workflow (`npm run build:pages` after `npm run coverage`) publishes `/tests.html` | `test/unit/test-catalog.test.js` (catalog contract: every test file contributes unique extractable names and exactly one area assignment, no stale assignments; rendered page carries every name under its chapter) |
| Fail-closed misconfiguration | `src/runtime.js`: `createRuntime()` marks broken state; `runtime.evaluateCommand()`, `runtime.evaluateArgv()`, and `runtime.evaluateHttp()` return `misconfigured` denials. `src/config.js` annotation errors (orphaned, duplicate, misplaced, malformed, mis-scoped, conflicting) are load errors. `src/guard.js` parse failures. `bin/shim.js` config read failure. CLI export stops with exit `2` on endpoint merge errors. | Plugin startup, hooks, alias runner, CLI `export` | `test/unit/config.test.js`, `test/unit/architecture.test.js`, `test/unit/http.test.js`, `test/integration/plugin.test.js`, `test/integration/cli.test.js` |

## Feature clusters

```mermaid
flowchart TB
  subgraph Core["Guard core"]
    GUARD["src/guard.js"]
    SHELL["src/shell.js"]
    VERDICT["src/verdict.js"]
  end

  subgraph Config["Configuration"]
    CONFIG["src/config.js"]
    JSONC["src/jsonc.js"]
    NONO["src/nono.js"]
    HTTP["src/http.js"]
  end

  subgraph Host["OpenCode host"]
    INDEX["src/index.js"]
    HOOKS["src/hooks.js"]
    RUNTIME["src/runtime.js"]
    REPORT["src/report.js"]
  end

  subgraph Alias["Script alias"]
    SHIMS["src/shims.js"]
    RUNNER["bin/shim.js"]
  end

  subgraph Interfaces["User interfaces"]
    CLI["bin/sub-sandbox.js"]
    TOOLS["sub_sandbox_* tools"]
  end

  CONFIG --> JSONC
  CONFIG --> NONO
  CONFIG --> HTTP
  NONO --> HTTP
  CONFIG --> GUARD
  NONO --> GUARD
  NONO --> SHELL
  GUARD --> SHELL
  INDEX --> HOOKS
  INDEX --> RUNTIME
  INDEX --> NONO
  HOOKS --> RUNTIME
  RUNTIME --> CONFIG
  RUNTIME --> GUARD
  RUNTIME --> SHIMS
  RUNTIME --> REPORT
  RUNTIME --> VERDICT
  VERDICT --> REPORT
  SHIMS --> RUNNER
  RUNNER --> GUARD
  RUNNER --> VERDICT
  CLI --> CONFIG
  CLI --> GUARD
  CLI --> NONO
  CLI --> HTTP
  TOOLS --> INDEX

  classDef input fill:#fef9c3,stroke:#a16207,stroke-width:1.5px,color:#422006
  classDef process fill:#dbeafe,stroke:#1d4ed8,stroke-width:1.5px,color:#172554
  classDef alias fill:#f3e8ff,stroke:#6b21a8,stroke-width:1.5px,color:#2e1065
  classDef nono fill:#cffafe,stroke:#0e7490,stroke-width:1.5px,color:#083344

  class CONFIG,JSONC,HTTP input
  class GUARD,SHELL,VERDICT,INDEX,HOOKS,RUNTIME,REPORT,CLI,TOOLS process
  class SHIMS,RUNNER alias
  class NONO nono

  style Core fill:#eff6ff,stroke:#1d4ed8,color:#172554
  style Config fill:#fefce8,stroke:#a16207,color:#422006
  style Host fill:#eff6ff,stroke:#1d4ed8,color:#172554
  style Alias fill:#faf5ff,stroke:#6b21a8,color:#2e1065
  style Interfaces fill:#f8fafc,stroke:#475569,color:#0f172a
```

## Call paths and coverage

| Call path | Evaluated by | Script-invoked guarded command | Notes |
|---|---|---|---|
| Shell tool call on V2 | `permission.evaluate`, `tool.execute.before`, `shell.create.before` | Checked by PATH alias wrapper and `bin/shim.js` | `permission.evaluate` makes a denial unapprovable. `tool.execute.before` catches raw compound command strings. |
| Session shell call with `!` on V2 | `shell.create.before` | Checked by PATH alias wrapper and `bin/shim.js` | Direct session-shell endpoint bypasses permission and tool hooks. |
| Shell tool call on V1 | `tool.execute.before` | Checked by PATH alias wrapper and `bin/shim.js` | `shell.env` injects the shim directory into `PATH`. |
| Session shell call on V1 | `tool.execute.before` in the tested host flow | Checked by PATH alias wrapper and `bin/shim.js` | `shell.env` injects the shim directory into `PATH`. Covered by the gated binary test. |
| Script run by either host path | Script file is not read. Alias checks final argv at call time through `evaluateArgv()` and shared `evaluateGuardTokens()`; denial handling uses shared verdict helpers. | Denied command returns exit code 126 before the real binary runs. | Bypassed by an absolute path, a `PATH` override, or direct `execve` without PATH lookup. |
| Guarded command called directly with a path such as `/usr/bin/mycommand` | `evaluateCommandString()` on the command line | Not applicable | Blocks only when the full command line is visible to a hook or parser layer. |
| `sub-sandbox why` or `sub_sandbox_why` | `evaluateCommandString()` | Not executed | Read-only decision check. Exit code 0 means allowed, 1 means denied, 2 means usage or config error. |
| `sub-sandbox why-http` or `sub_sandbox_why_http` | `evaluateHttp()` over compiled annotated webfetch policies (deny, then allow, then default deny) | Not executed; no request is made | Read-only method decision check for any method. Exit code 0 means allowed or unguarded, 1 means denied, 2 means usage or config error. `nono why --host` covers GET only. |
| OpenCode `webfetch` tool call | OpenCode permission rules for the tool | Not applicable | The annotation changes no tool decision inside OpenCode; the built-in fetch issues GET requests. |
| `curl`, `wget`, script, or absolute-path client under `nono run` with network filtering | nono network proxy `endpoint_policy` from the exported profile | Enforced by the proxy before forwarding | Direct egress and proxy-bypass attempts stay inside the proxy boundary under nono. The PATH alias plays no part. |
| Any shell path without a nono profile | Plugin hooks and PATH alias | Checked by PATH alias wrapper and `bin/shim.js` | CLI guards only. Filesystem and network access follows OpenCode and host policy. |
| `nono run --profile` | nono command policy plus kernel sandbox | Controlled by nono command policy | Exported guards are an approximation recorded in rule reasons and export notes. The plugin enforces the full guard if loaded. |
| Host exec outside OpenCode | None | None | Outside plugin coverage. Use nono for kernel-level boundaries. |

## Status and exit codes

| Context | Value | Meaning |
|---|---|---|
| Evaluation status | `allowed` | A guard matched and passed all checks. |
| Evaluation status | `denied` | A guard check failed, a deny guard matched, or configuration is broken. |
| Evaluation status | `unguarded` | No guard covers the command and unmatched mode is `allow`. |
| CLI `why` | `0` | Allowed or unguarded. |
| CLI `why` | `1` | Denied. |
| CLI `why` | `2` | Usage or configuration error. |
| CLI `why-http` | `0` | Allowed or unguarded (no annotated policy covers the host). |
| CLI `why-http` | `1` | Denied by explicit rule, unlisted-method default, or path default. |
| CLI `why-http` | `2` | Usage or configuration error, including an invalid method or URL argument. |
| CLI `export` | `2` | Endpoint merge errors in the base profile (both entry forms, duplicate domain entries, malformed rules); no profile is written. |
| Alias runner | `126` | Guard denial or unreadable shim config. |
| Alias runner | `127` | Intended binary not found or spawn failed. |

## Test level map

| Level | Files | What they prove |
|---|---|---|
| Unit | `test/unit/guard.test.js`, `test/unit/shell.test.js` | Pattern compilation, parameter discipline, wrapper unwrapping, exec forms, dynamic tokens. |
| Unit | `test/unit/config.test.js`, `test/unit/jsonc.test.js` | Configuration sources, OPENCODE_CONFIG_DIR precedence, fail-closed errors, annotated-webfetch HTTP policy extraction, JSONC parsing with comment association. |
| Unit | `test/unit/http.test.js` | Method annotation syntax and normalization, URL resource decomposition and rejections, policy merging and conflicts, deny-over-allow evaluation, `why-http` rendering, and `endpoint_policy` profile merging (plain, `endpoints`, and `endpoint_policy` entries). |
| Unit | `test/unit/test-catalog.test.js` | Tests-page catalog contract over the real tree: every test file contributes unique extractable names, and the rendered Tests markdown carries every name. |
| Unit | `test/unit/report.test.js` | Active config directory paths, denial event redaction, session summaries, live report folding, disabled and failed writes. |
| Unit | `test/unit/nono.test.js`, `test/unit/nono-translation.test.js`, `test/unit/nono-behavior.test.js`, `test/unit/nono-permutations.test.js` | Profile translation, approximation fidelity, default-allow deny conversion and warnings, scenario behavior, import round trips. |
| Unit | `test/unit/shims.test.js` | Alias config generation and `evaluateArgv()` verdicts. |
| Unit | `test/unit/architecture.test.js` | Immutable runtime API, command-string/argv parity, hook-to-shim handoff, shared config shape, misconfiguration fail-closed behavior, and denial reporting consistency across `permission`, `tool`, `shell`, and `alias` layers. |
| Integration | `test/integration/plugin.test.js` | V1 and V2 host hooks, permission hardening, `!`-equivalent shell creation path, script non-inspection, tools including `sub_sandbox_why_http`, round trip, session report recording and finalization. |
| Integration | `test/integration/shims.test.js` | Real script processes hitting alias wrappers for allow and deny guards, alias report events, stdin/stdout/stderr passthrough, redirection, pipelines, exit status, and expected bypasses for absolute paths and `PATH` overrides. |
| Integration | `test/integration/cli.test.js` | CLI subcommands including `why-http`, repeated `--guard` flags, endpoint-policy export and export-conflict exit codes, report queries, and exit codes. |
| Integration, gated | `test/integration/opencode-binary.test.js` | Real OpenCode 1.x (`/session/:id/shell`) and 2.x (`/api/session`, `/api/shell`) servers block a violating shell request before the stub binary runs. |
| Integration, gated | `test/integration/nono-binary.test.js` | Real nono validates exported profiles and returns expected `why` verdicts, including an exported HTTP `endpoint_policy` profile with GET `why --host` checks (the only method `--host` evaluates). |

The gated suites run when `OPENCODE_BIN` and `NONO_BIN` are set. The CI check workflow installs pinned nono and OpenCode 1.x/2.x container images, mounts a musl Node runtime for the shim runner, exports the binary variables, and runs the full unit, coverage, and integration suites without skipping those tests.
