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
import { materializeShims, prependShimToPath } from "./shims.js";

const PLUGIN_ID = "sub-sandbox";

function verdictMessage(verdict) {
  const first = verdict.reasons.find((r) => r.code !== "guard_match");
  const code = first?.code ?? "denied";
  const msg = first?.message ?? "guard denied this command";
  return `[sub-sandbox] denied (${code}): ${msg}`;
}

function buildState(options, cwd) {
  const loaded = loadGuardConfig({ options: options ?? {}, cwd });
  const broken = loaded.errors.length > 0;
  if (broken) {
    console.error(`[sub-sandbox] misconfigured, denying shell commands: ${loaded.errors.join("; ")}`);
  }
  for (const w of loaded.warnings) console.error(`[sub-sandbox] warning: ${w}`);
  return { ...loaded, broken, cwd };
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

function whyContent(state, evaluate, command, json) {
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
  const state = buildState(ctx.options ?? {}, cwd);
  state.shims = materializeShims({ guards: state.guards, unmatched: state.unmatched, cwd });
  const evaluate = makeEvaluator(state);

  try {
    await ctx.permission.hook("evaluate", (event) => {
      if (event.action !== "shell" && event.action !== "bash") return;
      for (const resource of event.resources ?? []) {
        if (typeof resource !== "string") continue;
        const verdict = evaluate(resource);
        if (verdict.status === "denied") {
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
      const verdict = evaluate(cmd);
      if (verdict.status === "denied") throw new Error(verdictMessage(verdict));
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
      if (event && state.shims.dir) {
        if (!event.env || typeof event.env !== "object") event.env = {};
        event.env.PATH = prependShimToPath(event.env.PATH ?? process.env.PATH ?? "", state.shims.dir);
      }
      const cmd = event?.command;
      if (typeof cmd !== "string" || !cmd) return;
      const verdict = evaluate(cmd);
      if (verdict.status === "denied") throw new Error(verdictMessage(verdict));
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
        execute: async (input) => ({ content: whyContent(state, evaluate, input.command, input.json) }),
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

  return () => state.shims.cleanup();
}

async function serverV1(input, options) {
  const cwd = input?.directory || input?.workdir || process.cwd();
  const opts = options && typeof options === "object" ? options : {};
  const state = buildState(opts, cwd);
  state.shims = materializeShims({ guards: state.guards, unmatched: state.unmatched, cwd });
  const evaluate = makeEvaluator(state);

  const hooks = {
    "tool.execute.before": async (toolInput, output) => {
      const toolId = toolInput?.tool;
      if (toolId !== "bash" && toolId !== "shell") return;
      const cmd = output?.args?.command ?? output?.args?.cmd;
      if (typeof cmd !== "string") return;
      const verdict = evaluate(cmd);
      if (verdict.status === "denied") throw new Error(verdictMessage(verdict));
    },
    // PATH alias injection so commands invoked inside shell scripts hit the
    // guard wrapper instead of the raw binary.
    "shell.env": (input, output) => {
      if (!output) return;
      if (!output.env || typeof output.env !== "object") output.env = {};
      output.env.PATH = prependShimToPath(output.env.PATH ?? process.env.PATH ?? "", state.shims.dir);
    },
    dispose: async () => {
      state.shims.cleanup();
    },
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
          execute: async (args) => whyContent(state, evaluate, args.command, args.json),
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
