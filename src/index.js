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

import { describeGuard, formatWhy } from "./guard.js";
import { registerShellHooks } from "./hooks.js";
import { describeHttpPolicy, formatWhyHttp } from "./http.js";
import { exportNonoProfile } from "./nono.js";
import { attachRuntimeAbort, createRuntime, runtimeState } from "./runtime.js";

const PLUGIN_ID = "sub-sandbox";

function resolveV1ToolModule() {
  try {
    return import.meta.resolve("@opencode-ai/plugin");
  } catch {
    // No import.meta.resolve (or it rejected the specifier): fall back
    // to the bare specifier and let the dynamic import try.
    return "@opencode-ai/plugin";
  }
}

async function importWithTimeout(specifier, timeoutMs) {
  let timer;
  try {
    return await Promise.race([
      import(specifier),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`timed out loading ${specifier}`)), timeoutMs);
        timer.unref?.();
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function sessionIDFromEvent(event) {
  const data = event?.data ?? event?.properties ?? {};
  return data?.sessionID ?? data?.sessionId ?? event?.sessionID ?? event?.properties?.sessionID ?? null;
}

function handleSessionEvent(runtime, type, sessionID) {
  const reporter = runtimeState(runtime).reporter;
  if (!reporter || !sessionID) return;
  if (type === "session.deleted") {
    reporter.flushSession(sessionID, { finalized: true, emitKind: "session" });
    return;
  }
  if (
    type === "session.idle" ||
    type === "session.status" ||
    type === "session.execution.succeeded" ||
    type === "session.execution.failed" ||
    type === "session.execution.interrupted"
  ) {
    reporter.flushSession(sessionID, { finalized: false, emitKind: "turn" });
  }
}

function whyContent(runtime, command, json) {
  return formatWhy(String(command), runtime.evaluateCommand(String(command)), { json: json === true });
}

function whyHttpContent(runtime, input) {
  const verdict = runtime.evaluateHttp(input?.method, input?.url);
  return formatWhyHttp(verdict, { json: input?.json === true });
}

function exportContent(state, input) {
  const { profile, notes, errors } = exportNonoProfile({
    guards: state.guards,
    baseProfile: state.profiles[0] ?? null,
    profileName: typeof input.name === "string" ? input.name : null,
    httpPolicies: state.httpPolicies ?? [],
  });
  if (input.withNotes === true) {
    return JSON.stringify({ profile, notes, ...(errors?.length ? { errors } : {}) }, null, 2);
  }
  return JSON.stringify(profile, null, 2);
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
    httpPolicies: (state.httpPolicies ?? []).map((p) => describeHttpPolicy(p)),
  }, null, 2);
}

const WHY_DESCRIPTION =
  "Check whether a shell command would pass the sub-sandbox CLI guards, without running it (like `nono why`). Returns allowed/denied with reasons.";
const EXPORT_DESCRIPTION =
  "Export the compiled CLI guards as a nono profile JSON (command_policies with default deny). Read-only; does not write files.";
const GUARDS_DESCRIPTION =
  "List the CLI guards compiled by sub-sandbox, their sources, and configuration warnings.";
const WHY_HTTP_DESCRIPTION =
  "Check whether an HTTP method + URL would pass the annotated webfetch method policies compiled by sub-sandbox, without making a request. Unlisted methods default to deny. Read-only.";

async function setupV2(ctx) {
  const cwd = ctx.location?.directory || process.cwd();
  const runtime = createRuntime(ctx.options ?? {}, cwd);
  const state = runtimeState(runtime);

  await registerShellHooks({
    runtime,
    beforePermission: (handler) => ctx.permission.hook("evaluate", handler),
    beforeTool: (handler) => ctx.tool.hook("execute.before", handler),
    beforeShell: (handler) => ctx.shell.hook("create.before", handler),
  });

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
        execute: async (input) => ({ content: whyContent(runtime, input.command, input.json) }),
      });
      editor.add({
        name: "sub_sandbox_why_http",
        description: WHY_HTTP_DESCRIPTION,
        input: {
          type: "object",
          properties: {
            method: { type: "string", description: "HTTP method to check, such as GET or POST" },
            url: { type: "string", description: "URL to check, such as https://api.example.com/v1/items" },
            json: { type: "boolean", description: "Return machine-readable JSON" },
          },
          required: ["method", "url"],
          additionalProperties: false,
        },
        execute: async (input) => ({ content: whyHttpContent(runtime, input ?? {}) }),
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

  if (ctx.event && typeof ctx.event.subscribe === "function") {
    const controller = new AbortController();
    attachRuntimeAbort(runtime, controller);
    void (async () => {
      try {
        const stream = ctx.event.subscribe({
          types: ["session.execution.succeeded", "session.execution.failed", "session.execution.interrupted", "session.deleted"],
          signal: controller.signal,
        });
        for await (const event of stream) {
          if (!event || typeof event.type !== "string") continue;
          handleSessionEvent(runtime, event.type, sessionIDFromEvent(event));
        }
      } catch (e) {
        if (!controller.signal.aborted) console.error(`[sub-sandbox] session event stream error: ${e.message}`);
      }
    })();
  }

  return () => runtime.dispose();
}

async function serverV1(input, options) {
  const cwd = input?.directory || input?.workdir || process.cwd();
  const opts = options && typeof options === "object" ? options : {};
  const runtime = createRuntime(opts, cwd);
  const state = runtimeState(runtime);
  const hooks = {};

  await registerShellHooks({
    runtime,
    beforeTool: (handler) => {
      hooks["tool.execute.before"] = async (toolInput, output) => {
        const cmd = output?.args?.command ?? output?.args?.cmd;
        return handler({
          tool: toolInput?.tool,
          sessionID: toolInput?.sessionID,
          input: { command: cmd },
        });
      };
    },
    // PATH alias injection so commands invoked inside shell scripts hit the
    // guard wrapper instead of the raw binary.
    injectShellEnv: (handler) => {
      hooks["shell.env"] = (envInput, output) => handler(output, envInput?.sessionID);
    },
  });

  hooks.event = async (payload) => {
    const event = payload?.event;
    if (!event || typeof event.type !== "string") return;
    if (event.type === "session.status") {
      const status = event.properties?.status;
      if (!(status === "idle" || status?.type === "idle")) return;
    }
    handleSessionEvent(runtime, event.type, sessionIDFromEvent(event));
  };
  hooks.dispose = () => runtime.dispose();

  // Best-effort V1 custom tools (the helper module is host-provided in
  // .opencode/plugin installs; when it cannot be resolved, the CLI covers
  // `why`/`export` for V1 users).
  try {
    const specifier = resolveV1ToolModule();
    if (specifier) {
      const mod = await importWithTimeout(specifier, 2000);
      const tool = mod.tool;
      if (tool && typeof tool === "function" && tool.schema) {
        hooks.tool = {
          sub_sandbox_why: tool({
            description: WHY_DESCRIPTION,
            args: {
              command: tool.schema.string().describe("Shell command line to check"),
              json: tool.schema.boolean().optional().describe("Return machine-readable JSON"),
            },
            execute: async (args) => whyContent(runtime, args.command, args.json),
          }),
          sub_sandbox_why_http: tool({
            description: WHY_HTTP_DESCRIPTION,
            args: {
              method: tool.schema.string().describe("HTTP method to check, such as GET or POST"),
              url: tool.schema.string().describe("URL to check"),
              json: tool.schema.boolean().optional().describe("Return machine-readable JSON"),
            },
            execute: async (args) => whyHttpContent(runtime, args ?? {}),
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
