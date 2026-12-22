# AGENTS.md

sub-sandbox is an OpenCode plugin (compatible with OpenCode v1 and v2, one
entrypoint in `src/index.js`) that compiles shell permission globs into
strict CLI guards and exports them as nono profiles. Zero runtime
dependencies; plain JS ESM; Node ≥ 18 for tests/CLI.

## Testing — read this first

- **Core unit tests are the default gate.** Run `npm test` (alias:
  `npm run test:unit`) before committing. These live in `test/unit/` and
  must always pass: shell parsing, guard compilation/evaluation, nono
  export/import, config loading, JSONC.
- **Only run integration tests in environments that permit it.**
  `test/integration/` contains host-simulation and CLI-subprocess tests
  plus gated real-binary suites (`NONO_BIN=…`, `OPENCODE_BIN=…`,
  `RTK_PLUGIN_PATH=…`) that boot real `opencode serve` / `nono`
  processes. Run `npm run test:integration` only where spawning server
  processes and loopback HTTP is actually permitted and those binaries
  exist. In restricted sandboxes the process spawner/server may be
  killed mid-run (observed: harness daemon terminates the command) —
  do not retry booting real binaries there; rely on the unit tests and
  the host-simulation tests in `test/integration/plugin.test.js`
  (which may be run selectively with `node --test` on that one file
  when subprocess spawning is allowed). The gated suites skip cleanly
  when their env vars are unset — never remove the gates.
- **Coverage gate is 100%** for lines, statements, and functions
  (`npm run coverage`). Keep it at 100% when adding code or tests.

## Compatibility rules (v1 + v2)

- One default export: `{ id, setup }` for v2 plus `server` for v1.
  `Plugin.define` is the identity function — do not add a runtime
  dependency on `@opencode/plugin`.
- v2 enforcement layers, all registered in `setup`: `permission.evaluate`
  (deny cannot be approved past), `tool.execute.before` (shell tool raw
  input), `shell.create.before` (covers direct session-shell calls,
  which bypass the other two on v2). Keep all three.
- v1 enforcement: `server(input, options)` returning
  `tool.execute.before` only (full args are available there; there is
  no permission-evaluate equivalent), plus `shell.env` for PATH alias
  injection. Custom tools on v1 are best-effort via a dynamic, guarded
  import of `@opencode-ai/plugin` — never make enforcement depend on it.
- Standard shell-script guard is the PATH alias/shim mechanism
  (`src/shims.js`, `bin/shim.js`): prepend the shim dir to PATH via shell
  hooks (v2 `shell.create.before` / v1 `shell.env`), wrappers check the
  final argv (`evaluateArgv`, same why engine) before exec'ing the
  intended binary. Never inspect/parse/read shell script contents — the
  alias intercepts at call time. Keep `evaluateArgv` and
  `evaluateCommandString` on the shared guard evaluator so direct and
  script decisions stay identical.
- Keep `main` and `exports["."]` in package.json pointing at
  `src/index.js` (v1 package loading uses `main`).
- Command-rewriting plugins (e.g. RTK, which rewrites to bare
  `rtk <cmd>` in the same hook) may load before us: keep transparent
  wrappers (`rtk`, `env`, `sudo`, `timeout`, …) unwrapped in
  `src/shell.js` so wrapped invocations stay guarded.
- Follow nono *runtime* semantics for unguarded commands: unlisted
  commands continue unmediated under the session sandbox, which is the
  plugin's unmatched pass-through. `nono why` answering
  `command_not_policy_controlled`/denied for unlisted commands is the
  mediated-edge query, not a runtime block — do not flip the
  `unmatched` default to mimic it.

## Documentation rules

- Treat `docs/design.md`, `docs/feature-map.md`, and `README.md` as part of
  the code change. When behavior, configuration, CLI flags, hooks, source
  symbols, call paths, or tests change, update every affected document in
  the same commit.
- Treat tests as documentation: write test names as behavioral
  statements, assign every test file to exactly one area in
  `scripts/test-catalog.mjs` (`TEST_AREAS`), and keep the generated
  Tests page complete. The catalog contract test
  (`test/unit/test-catalog.test.js`) enforces both; a test file without
  an area assignment fails that contract.
- Describe the current state only. Never record changes as deltas,
  changelog entries, or migration notes. Replace stale text in place.
  Avoid words such as "now", "previously", "new", "added", "changed",
  "removed", and tier labels unless they describe runtime behavior.
- Keep `docs/design.md` in explanation mode and `docs/feature-map.md` in
  reference mode. Keep their Mermaid diagrams, tables, and color palette in
  sync with the current code.
- Before committing, check every changed doc claim against the code:
  symbol names, file paths, commands, flags, test files, and behavior.

## Conventions

- Use conventional-commit subjects (`feat:`, `fix:`, `feat(scope):`,
  …): the release workflow bumps the version and cuts a GitHub release
  on merge to main based on them (see `scripts/next-version.mjs`).
  `docs:`/`ci:`/`chore:` subjects cut no release.
- Fail closed: misconfiguration denies shell commands rather than
  running unguarded; parse failures mentioning a guarded command deny.
- Non-goals stay non-goals: no tests/docs beyond what the task asks,
  no new runtime dependencies.
- `npm test` must stay green with no network and no binaries installed.
