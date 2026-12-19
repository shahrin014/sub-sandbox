// sub-sandbox: an OpenCode plugin that acts as a CLI guard sandbox.
//
// Use it when you cannot control the environment your agent runs in but you
// can install an OpenCode plugin. Shell permission globs (and guard patterns
// declared in plugin options or a nono-shaped profile) are compiled into
// strict CLI guards: a guarded command must carry its mandatory parameters
// with their mandatory values, and wrapper / compound-command / interpreter
// tricks cannot bypass the guard. Guards can also be exported as a nono
// profile for kernel-level enforcement under `nono run`.
//
// One entrypoint supports both plugin APIs:
//  - V2 (`setup`, OpenCode 2.x): permission.evaluate hook (deny cannot be
//    approved past), tool.execute.before second layer, shell.create.before
//    (direct session-shell calls + PATH alias injection), and the
//    sub_sandbox_* read-only tools via ctx.tool.transform.
//  - V1 (`server`, OpenCode 1.x): tool.execute.before throws on violation;
//    shell.env injects the PATH alias directory; the same read-only tools
//    are registered when the V1 tool helper is resolvable, otherwise the
//    `sub-sandbox` CLI provides `why`/`export`.
//
// Script-invoked commands are handled by PATH aliases (src/shims.js):
// guarded commands are wrapped by a checker that evaluates the final
// argv (why semantics) before exec'ing the intended binary. Shell script
// contents are never read or evaluated.

import { loadGuardConfig } from "./config.js";
import { describeGuard, evaluateCommandString, formatWhy } from "./guard.js";
import { exportNonoProfile } from "./nono.js";
import { createReporter } from "./report.js";
import { materializeShims, prependShimToPath } from "./shims.js";

const PLUGIN_ID = "sub-sandbox";

function verdictMessage(verdict) {
  const first = verdict.reasons.find((r) => r.code !== "guard_match");
  const code = first?.code ?? "denied";
  const msg = first?.message ?? "guard denied this command";
  return `[sub-sandbox] denied (${code}): ${msg}`;
}

function buildState(options, cwd, env = process.env) {
  const loaded = loadGuardConfig({ options: options ?? {}, cwd, env });
  const broken = loaded.errors.length > 0;
  if (broken) {
    console.error(`[sub-sandbox] misconfigured, denying shell commands: ${loaded.errors.join("; ")}`);
  }
  for (const w of loaded.warnings) console.error(`[sub-sandbox] warning: ${w}`);
  return { ...loaded, broken, cwd };
}

function createRuntime(options, cwd, env = process.env) {
  const state = buildState(options, cwd, env);
  const report = createReporter(options?.sessionReport, { env, cwd });
  state.report = report;
  state.shims = materializeShims({ guards: state.guards, unmatched: state.unmatched, cwd, env, report: report.shimConfig });
  return { state, evaluate: makeEvaluator(state) };
}

function makeEvaluator(state) {
  return (input) => {
    if (state.broken) {
      return {
        status: "denied",
        reasons: [{ code: "misconfigured", message: `sub-sandbox configuration is invalid: ${state.errors.join("; ")}` }],
        subcommands: [],
      };
    }
    return evaluateCommandString(input, state.guards, { unmatched: state.unmatched, cwd: state.cwd });
  };
}

function injectShimEnv(container, shimDir, sessionID) {
  if (!container) return;
  if (!container.env || typeof container.env !== "object") container.env = {};
  container.env.PATH = prependShimToPath(container.env.PATH ?? process.env.PATH ?? "", shimDir);
  if (typeof sessionID === "string" && sessionID) container.env.SUB_SANDBOX_SESSION_ID = sessionID;
}

function sessionIDFromEvent(event) {
  const data = event?.data ?? event?.properties ?? {};
  return data?.sessionID ?? data?.sessionId ?? event?.sessionID ?? event?.properties?.sessionID ?? null;
}

function sessionIDFromShellEvent(event) {
  return event?.sessionID ?? event?.env?.OPENCODE_SESSION_ID ?? event?.env?.SUB_SANDBOX_SESSION_ID ?? null;
}

function handleSessionEvent(report, type, sessionID) {
  if (!report || !sessionID) return;
  if (type === "session.deleted") {
    report.flushSession(sessionID, { finalized: true, emitKind: "session" });
    return;
  }
  if (
    type === "session.idle" ||
    type === "session.status" ||
    type === "session.execution.succeeded" ||
    type === "session.execution.failed" ||
    type === "session.execution.interrupted"
  ) {
    report.flushSession(sessionID, { finalized: false, emitKind: "turn" });
  }
}

function recordDenied(verdict, report, details) {
  if (verdict.status !== "denied") return false;
  report?.recordDenial({ verdict, ...details });
  return true;
}

function denyOrThrow(verdict, report, details) {
  if (!recordDenied(verdict, report, details)) return;
  throw new Error(verdictMessage(verdict));
}

async function finalizeRuntime(state, eventAbort = null) {
  eventAbort?.abort();
  await state.report.flushAll({ finalized: true, emitKind: "shutdown" });
  state.shims.cleanup();
}

function whyContent(evaluate, command, json) {
  return formatWhy(String(command), evaluate(String(command)), { json: json === true });
}

function exportContent(state, input) {
  const { profile, notes } = exportNonoProfile({
    guards: state.guards,
    baseProfile: state.profiles[0] ?? null,
    profileName: typeof input.name === "string" ? input.name : null,
  });
  return input.withNotes === true
    ? JSON.stringify({ profile, notes }, null, 2)
    : JSON.stringify(profile, null, 2);
}

function guardsContent(state) {
  return JSON.stringify({
    unmatched: state.unmatched,
    broken: state.broken,
    errors: state.errors,
    warnings: state.warnings,
    sources: state.sources,
    shims: state.shims ? { dir: state.shims.dir, commands: state.shims.commandNames } : null,
    guards: state.guards.map((g) => describeGuard(g)),
  }, null, 2);
}

const WHY_DESCRIPTION =
  "Check whether a shell command would pass the sub-sandbox CLI guards, without running it (like `nono why`). Returns allowed/denied with reasons.";
const EXPORT_DESCRIPTION =
  "Export the compiled CLI guards as a nono profile JSON (command_policies with default deny). Read-only; does not write files.";
const GUARDS_DESCRIPTION =
  "List the CLI guards compiled by sub-sandbox, their sources, and configuration warnings.";

async function setupV2(ctx) {
  const cwd = ctx.location?.directory || process.cwd();
  const { state, evaluate } = createRuntime(ctx.options ?? {}, cwd);

  try {
    await ctx.permission.hook("evaluate", (event) => {
      if (event.action !== "shell" && event.action !== "bash") return;
      for (const resource of event.resources ?? []) {
        if (typeof resource !== "string") continue;
        const verdict = evaluate(resource);
        if (recordDenied(verdict, state.report, { sessionID: event.sessionID, layer: "permission.evaluate", command: resource, cwd: state.cwd })) {
          event.effect = "deny";
          event.message = verdictMessage(verdict);
          return;
        }
      }
    });
  } catch (e) {
    console.error(`[sub-sandbox] could not register permission hook: ${e.message}`);
  }

  try {
    await ctx.tool.hook("execute.before", (event) => {
      if (event.tool !== "shell" && event.tool !== "bash") return;
      const input = event.input && typeof event.input === "object" ? event.input : {};
      const cmd = input.command ?? input.cmd;
      if (typeof cmd !== "string") return;
      denyOrThrow(evaluate(cmd), state.report, { sessionID: event.sessionID, layer: "tool.execute.before", command: cmd, cwd: state.cwd });
    });
  } catch (e) {
    console.error(`[sub-sandbox] could not register tool hook: ${e.message}`);
  }

  // Third layer: shell creation. Direct session-shell calls
  // (POST /api/session/{id}/shell) bypass permission and tool hooks on V2
  // but still pass through shell creation, so a throw here blocks them.
  // The same hook prepends the alias/shim directory to PATH so guarded
  // commands called from inside shell scripts hit the guard wrapper.
  try {
    await ctx.shell.hook("create.before", (event) => {
      const sessionID = sessionIDFromShellEvent(event);
      if (event && state.shims.dir) injectShimEnv(event, state.shims.dir, sessionID);
      const cmd = event?.command;
      if (typeof cmd !== "string" || !cmd) return;
      denyOrThrow(evaluate(cmd), state.report, { sessionID, layer: "shell.create.before", command: cmd, cwd: state.cwd });
    });
  } catch (e) {
    console.error(`[sub-sandbox] could not register shell hook: ${e.message}`);
  }

  try {
    await ctx.tool.transform((editor) => {
      editor.add({
        name: "sub_sandbox_why",
        description: WHY_DESCRIPTION,
        input: {
          type: "object",
          properties: {
            command: { type: "string", description: "Shell command line to check" },
            json: { type: "boolean", description: "Return machine-readable JSON" },
          },
          required: ["command"],
          additionalProperties: false,
        },
        execute: async (input) => ({ content: whyContent(evaluate, input.command, input.json) }),
      });
      editor.add({
        name: "sub_sandbox_export_nono",
        description: EXPORT_DESCRIPTION,
        input: {
          type: "object",
          properties: {
            name: { type: "string", description: "Profile name (meta.name) when no profile file was loaded" },
            withNotes: { type: "boolean", description: "Wrap profile with export notes explaining nono matcher approximations" },
          },
          additionalProperties: false,
        },
        execute: async (input) => ({ content: exportContent(state, input ?? {}) }),
      });
      editor.add({
        name: "sub_sandbox_guards",
        description: GUARDS_DESCRIPTION,
        input: { type: "object", properties: {}, additionalProperties: false },
        execute: async () => ({ content: guardsContent(state) }),
      });
    });
  } catch (e) {
    console.error(`[sub-sandbox] could not register tools: ${e.message}`);
  }

  let eventAbort = null;
  if (ctx.event && typeof ctx.event.subscribe === "function") {
    const controller = new AbortController();
    eventAbort = controller;
    void (async () => {
      try {
        const stream = ctx.event.subscribe({
          types: ["session.execution.succeeded", "session.execution.failed", "session.execution.interrupted", "session.deleted"],
          signal: controller.signal,
        });
        for await (const event of stream) {
          if (!event || typeof event.type !== "string") continue;
          handleSessionEvent(state.report, event.type, sessionIDFromEvent(event));
        }
      } catch (e) {
        if (!controller.signal.aborted) console.error(`[sub-sandbox] session event stream error: ${e.message}`);
      }
    })();
  }

  return () => finalizeRuntime(state, eventAbort);
}

async function serverV1(input, options) {
  const cwd = input?.directory || input?.workdir || process.cwd();
  const opts = options && typeof options === "object" ? options : {};
  const { state, evaluate } = createRuntime(opts, cwd);

  const hooks = {
    "tool.execute.before": async (toolInput, output) => {
      const toolId = toolInput?.tool;
      if (toolId !== "bash" && toolId !== "shell") return;
      const cmd = output?.args?.command ?? output?.args?.cmd;
      if (typeof cmd !== "string") return;
      denyOrThrow(evaluate(cmd), state.report, { sessionID: toolInput?.sessionID, layer: "tool.execute.before", command: cmd, cwd: state.cwd });
    },
    // PATH alias injection so commands invoked inside shell scripts hit the
    // guard wrapper instead of the raw binary.
    "shell.env": (input, output) => {
      injectShimEnv(output, state.shims.dir, input?.sessionID);
    },
    event: async (payload) => {
      const event = payload?.event;
      if (!event || typeof event.type !== "string") return;
      if (event.type === "session.status") {
        const status = event.properties?.status;
        if (!(status === "idle" || status?.type === "idle")) return;
      }
      handleSessionEvent(state.report, event.type, sessionIDFromEvent(event));
    },
    dispose: () => finalizeRuntime(state),
  };

  // Best-effort V1 custom tools (the helper module is host-provided in
  // .opencode/plugin installs; when it cannot be resolved, the CLI covers
  // `why`/`export` for V1 users).
  try {
    const mod = await import("@opencode-ai/plugin");
    const tool = mod.tool;
    if (tool && typeof tool === "function" && tool.schema) {
      hooks.tool = {
        sub_sandbox_why: tool({
          description: WHY_DESCRIPTION,
          args: {
            command: tool.schema.string().describe("Shell command line to check"),
            json: tool.schema.boolean().optional().describe("Return machine-readable JSON"),
          },
          execute: async (args) => whyContent(evaluate, args.command, args.json),
        }),
        sub_sandbox_export_nono: tool({
          description: EXPORT_DESCRIPTION,
          args: {
            name: tool.schema.string().optional().describe("Profile name (meta.name)"),
            withNotes: tool.schema.boolean().optional().describe("Include export notes"),
          },
          execute: async (args) => exportContent(state, args ?? {}),
        }),
        sub_sandbox_guards: tool({
          description: GUARDS_DESCRIPTION,
          args: {},
          execute: async () => guardsContent(state),
        }),
      };
    }
  } catch {
    // V1 tools unavailable in this host; enforcement hook above still applies.
  }
  return hooks;
}

export default {
  id: PLUGIN_ID,
  setup: setupV2,
  server: serverV1,
};
