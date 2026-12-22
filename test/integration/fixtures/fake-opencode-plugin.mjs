// Fake @opencode-ai/plugin tool helper for the V1 tools subprocess
// test: `tool(def)` returns its definition, and the schema builders
// return chainable no-op placeholders, mirroring the surface
// sub-sandbox's V1 registration uses.

class FakeSchema {
  describe() { return this; }
  optional() { return this; }
}

export function tool(definition) {
  return definition;
}
tool.schema = {
  string: () => new FakeSchema(),
  boolean: () => new FakeSchema(),
};
