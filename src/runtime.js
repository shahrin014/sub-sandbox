// Immutable runtime context.
//
// One compiled configuration, reporter, and shim instance are constructed once
// per plugin startup. Host hooks and read-only tools use the narrow runtime API
// so V1 and V2 share evaluation, denial handling, PATH injection, reporting,
// and disposal.

import { loadGuardConfig } from "./config.js";
import { evaluateArgv, evaluateCommandString } from "./guard.js";
import { evaluateHttp } from "./http.js";
import { createReporter } from "./report.js";
import { materializeShims, prependShimToPath } from "./shims.js";
import { applyVerdict, recordVerdict, verdictMessage } from "./verdict.js";

const INTERNALS = new WeakMap();

export { applyVerdict, recordVerdict, verdictMessage };

function buildState(options, cwd, env) {
  const loaded = loadGuardConfig({ options: options ?? {}, cwd, env });
  const broken = loaded.errors.length > 0;
  if (broken) {
    console.error(`[sub-sandbox] misconfigured, denying shell commands: ${loaded.errors.join("; ")}`);
  }
  for (const w of loaded.warnings) console.error(`[sub-sandbox] warning: ${w}`);
  return { ...loaded, broken, cwd, env };
}

function misconfiguredVerdict(state, argv = null) {
  return {
    status: "denied",
    reasons: [{ code: "misconfigured", message: `sub-sandbox configuration is invalid: ${state.errors.join("; ")}` }],
    subcommands: [],
    ...(argv ? { argv } : {}),
  };
}

function misconfiguredHttpVerdict(state, method, url) {
  return {
    status: "denied",
    method: String(method ?? ""),
    url: String(url ?? ""),
    domain: null,
    path: null,
    reasons: [{ code: "misconfigured", message: `sub-sandbox configuration is invalid: ${state.errors.join("; ")}` }],
    policies: [],
  };
}

export function createRuntime(options, cwd, env = process.env) {
  const state = buildState(options, cwd, env);
  const reporter = createReporter(options?.sessionReport, { env, cwd });
  const shims = materializeShims({
    guards: state.guards,
    unmatched: state.unmatched,
    cwd,
    env,
    report: reporter.shimConfig,
  });

  let eventAbort = null;
  let disposed = false;

  const runtime = Object.freeze({
    evaluateCommand(input) {
      if (state.broken) return misconfiguredVerdict(state);
      return evaluateCommandString(input, state.guards, {
        unmatched: state.unmatched,
        cwd: state.cwd,
        env: state.env,
      });
    },

    evaluateHttp(method, url) {
      if (state.broken) return misconfiguredHttpVerdict(state, method, url);
      return evaluateHttp(state.httpPolicies ?? [], method, url);
    },

    evaluateArgv(command, args = []) {
      const argv = [String(command), ...args.map((a) => String(a))];
      if (state.broken) return misconfiguredVerdict(state, argv);
      return evaluateArgv(command, args, state.guards, {
        unmatched: state.unmatched,
        cwd: state.cwd,
        env: state.env,
      });
    },

    deny(verdict, details = {}) {
      return applyVerdict(verdict, { cwd: state.cwd, reporter, ...details });
    },

    injectShims(container, sessionID) {
      if (!container || !shims.dir) return;
      if (!container.env || typeof container.env !== "object") container.env = {};
      container.env.PATH = prependShimToPath(container.env.PATH ?? state.env.PATH ?? process.env.PATH ?? "", shims.dir);
      if (typeof sessionID === "string" && sessionID) container.env.SUB_SANDBOX_SESSION_ID = sessionID;
    },

    async dispose() {
      if (disposed) return;
      disposed = true;
      eventAbort?.abort();
      await reporter.flushAll({ finalized: true, emitKind: "shutdown" });
      shims.cleanup();
    },
  });

  const view = Object.freeze({
    ...state,
    reporter,
    shims,
  });

  INTERNALS.set(runtime, {
    view,
    setEventAbort(controller) {
      eventAbort = controller;
    },
  });

  return runtime;
}

export function runtimeState(runtime) {
  const internal = INTERNALS.get(runtime);
  if (!internal) throw new TypeError("expected a sub-sandbox runtime");
  return internal.view;
}

export function attachRuntimeAbort(runtime, controller) {
  const internal = INTERNALS.get(runtime);
  if (!internal) throw new TypeError("expected a sub-sandbox runtime");
  internal.setEventAbort(controller);
}
