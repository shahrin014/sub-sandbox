// Host-neutral shell hook handlers.
//
// Host integrations provide registration callbacks and adapt their event
// shapes. The handlers here evaluate command strings through the runtime and
// route denials through the shared runtime.deny() reporter/error path.

import { runtimeState } from "./runtime.js";

function sessionIDFromShellEvent(event) {
  return event?.sessionID ?? event?.env?.OPENCODE_SESSION_ID ?? event?.env?.SUB_SANDBOX_SESSION_ID ?? null;
}

export function createShellHookHandlers(runtime) {
  const permission = (event) => {
    if (!event || (event.action !== "shell" && event.action !== "bash")) return;
    for (const resource of event.resources ?? []) {
      if (typeof resource !== "string") continue;
      const error = runtime.deny(runtime.evaluateCommand(resource), {
        sessionID: event.sessionID,
        layer: "permission.evaluate",
        command: resource,
      });
      if (error) {
        event.effect = "deny";
        event.message = error.message;
        return;
      }
    }
  };

  const tool = (event) => {
    if (!event || (event.tool !== "shell" && event.tool !== "bash")) return;
    const input = event.input && typeof event.input === "object" ? event.input : {};
    const cmd = input.command ?? input.cmd;
    if (typeof cmd !== "string") return;
    const error = runtime.deny(runtime.evaluateCommand(cmd), {
      sessionID: event.sessionID,
      layer: "tool.execute.before",
      command: cmd,
    });
    if (error) throw error;
  };

  const shell = (event) => {
    const sessionID = sessionIDFromShellEvent(event);
    if (event && runtimeState(runtime).shims.dir) runtime.injectShims(event, sessionID);
    const cmd = event?.command;
    if (typeof cmd !== "string" || !cmd) return;
    const error = runtime.deny(runtime.evaluateCommand(cmd), {
      sessionID,
      layer: "shell.create.before",
      command: cmd,
    });
    if (error) throw error;
  };

  const injectShellEnv = (container, sessionID) => {
    runtime.injectShims(container, sessionID);
  };

  return { permission, tool, shell, injectShellEnv };
}

export async function registerShellHooks(input, maybeCallbacks) {
  const options = maybeCallbacks === undefined ? (input ?? {}) : { ...maybeCallbacks, runtime: input };
  const { runtime, beforePermission, beforeTool, beforeShell, injectShellEnv } = options;
  if (!runtime) throw new TypeError("registerShellHooks requires a runtime");
  const handlers = createShellHookHandlers(runtime);
  const registrations = [
    ["permission", beforePermission, handlers.permission],
    ["tool", beforeTool, handlers.tool],
    ["shell", beforeShell, handlers.shell],
    ["shell env", injectShellEnv, handlers.injectShellEnv],
  ];
  for (const [label, register, handler] of registrations) {
    if (typeof register !== "function") continue;
    try {
      await register(handler);
    } catch (e) {
      console.error(`[sub-sandbox] could not register ${label} hook: ${e.message}`);
    }
  }
  return handlers;
}
