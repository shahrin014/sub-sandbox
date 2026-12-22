// Module customization hook redirecting "@opencode-ai/plugin" to the
// fake module named by SUB_SANDBOX_FAKE_PLUGIN_URL (a file URL).

export async function resolve(specifier, context, nextResolve) {
  if (specifier === "@opencode-ai/plugin" && process.env.SUB_SANDBOX_FAKE_PLUGIN_URL) {
    return { url: process.env.SUB_SANDBOX_FAKE_PLUGIN_URL, shortCircuit: true };
  }
  return nextResolve(specifier, context);
}
