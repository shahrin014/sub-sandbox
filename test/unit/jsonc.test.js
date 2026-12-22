import { test } from "node:test";
import assert from "node:assert/strict";
import { parseJsonc, parseJsoncWithAnnotations } from "../../src/jsonc.js";

test("parses comments and trailing commas", () => {
  const v = parseJsonc(`{
    // line comment
    "a": [1, 2, /* block */ 3,],
    "b": "not // a comment",
  }`);
  assert.deepEqual(v, { a: [1, 2, 3], b: "not // a comment" });
});

test("annotated parse associates leading and inside block comments with their object", () => {
  const { value, annotations } = parseJsoncWithAnnotations(`{
    "permissions": [
      {
        "action": "webfetch",
        "effect": "allow"
        /* method: { GET: "allow" } */
      },
      /* method: { POST: "deny" } */
      { "action": "webfetch", "effect": "allow" },
      { "note": "not /* a comment */ here" }
    ]
  }`);
  const methodAnns = annotations.filter((a) => a.content.includes("method:"));
  assert.equal(methodAnns.length, 2);
  assert.equal(methodAnns[0].kind, "inside");
  assert.equal(methodAnns[0].target, value.permissions[0]);
  assert.equal(methodAnns[1].kind, "leading");
  assert.equal(methodAnns[1].target, value.permissions[1]);
  assert.ok(methodAnns.every((a) => typeof a.offset === "number"));
  // plain parse sees the same value
  assert.deepEqual(parseJsonc(`{ "a": [1, /* x */ 2] }`), { a: [1, 2] });
});

test("annotated parse marks comments with no following object as orphans", () => {
  const trailing = parseJsoncWithAnnotations(`{ "a": [1, 2 /* method: { GET: "allow" } */] }`);
  const ann = trailing.annotations.find((a) => a.content.includes("method:"));
  assert.equal(ann.kind, "orphan");
  assert.equal(ann.target, null);

  const scalar = parseJsoncWithAnnotations(`{ "a": /* method: { GET: "allow" } */ 1 }`);
  const scalarAnn = scalar.annotations.find((a) => a.content.includes("method:"));
  assert.equal(scalarAnn.kind, "inside");
  assert.equal(scalarAnn.target, scalar.value);

  const afterTop = parseJsoncWithAnnotations(`{ "a": 1 } /* method: { GET: "allow" } */`);
  const topAnn = afterTop.annotations.find((a) => a.content.includes("method:"));
  assert.equal(topAnn.kind, "orphan");
});

test("rejects missing commas in objects and arrays", () => {
  assert.throws(() => parseJsonc('{ "a": 1 "b": 2 }'), /expected ',' or '}'/);
  assert.throws(() => parseJsonc("[1 2]"), /expected ',' or ']'/);
  assert.throws(() => parseJsoncWithAnnotations('{ "a": [1 2] }'), /expected ',' or ']'/);
});

test("rejects malformed input with file and offset context", () => {
  assert.throws(() => parseJsonc("{ 'single': 1 }", "cfg.jsonc"), /cfg\.jsonc/);
  assert.throws(() => parseJsonc('{"a": }'), /offset/);
});
