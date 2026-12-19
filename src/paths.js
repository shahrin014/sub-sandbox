// OpenCode path resolution shared by config loading and session reports.

import { homedir } from "node:os";
import { join, resolve } from "node:path";

// Active OpenCode global config directory. Precedence matches OpenCode issue
// #3: OPENCODE_CONFIG_DIR, then XDG_CONFIG_HOME/opencode, then
// HOME/.config/opencode.
export function activeOpenCodeConfigDir(env = process.env) {
  const explicit = typeof env.OPENCODE_CONFIG_DIR === "string" ? env.OPENCODE_CONFIG_DIR.trim() : "";
  if (explicit) return resolve(explicit);
  const home = env.HOME || homedir();
  const base = env.XDG_CONFIG_HOME || join(home, ".config");
  return join(base, "opencode");
}
