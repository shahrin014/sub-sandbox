import { test } from "node:test";
import assert from "node:assert/strict";
import { parseJsonc } from "../../src/jsonc.js";

test("parses comments and trailing commas", () => {
  const v = parseJsonc(`{
    // line comment
    "a": [1, 2, /* block */ 3,],
    "b": "not // a comment",
  }`);
  assert.deepEqual(v, { a: [1, 2, 3], b: "not // a comment" });
});

test("rejects malformed input with file and offset context", () => {
  assert.throws(() => parseJsonc("{ 'single': 1 }", "cfg.jsonc"), /cfg\.jsonc/);
  assert.throws(() => parseJsonc('{"a": }'), /offset/);
});
