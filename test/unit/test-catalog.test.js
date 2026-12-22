// Contract tests for the Tests page catalog (scripts/test-catalog.mjs):
// the suite itself is the documentation source, so every test file must
// contribute extractable, unique behavioral names, and the rendered
// page must carry all of them.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { collectTestCatalog, renderTestsMarkdown } from "../../scripts/test-catalog.mjs";

const repoTestRoot = join(import.meta.dirname, "..");

test("catalog covers every test file with unique extractable names", () => {
  const catalog = collectTestCatalog(repoTestRoot);
  const files = catalog.map((entry) => entry.file);
  for (const expected of [
    "unit/test-catalog.test.js",
    "unit/http.test.js",
    "unit/guard.test.js",
    "integration/plugin.test.js",
    "integration/cli.test.js",
    "integration/nono-binary.test.js",
    "integration/opencode-binary.test.js",
  ]) {
    assert.ok(files.includes(expected), `catalog includes ${expected}`);
  }
  for (const { file, tests } of catalog) {
    assert.ok(tests.length > 0, `${file} contributes at least one test name`);
    const names = tests.map((t) => t.name);
    assert.equal(new Set(names).size, names.length, `${file} has no duplicate test names`);
    for (const { name, line } of tests) {
      assert.ok(name.length > 0 && line > 0, `${file}:${line} has a usable name and line`);
      assert.doesNotMatch(name, /[\t\r\n]/, `${file}:${line} name is a single line`);
    }
  }
});

test("rendered Tests markdown carries every catalogued name", () => {
  const catalog = collectTestCatalog(repoTestRoot);
  const markdown = renderTestsMarkdown(catalog);
  assert.match(markdown, /^# Tests$/m);
  for (const { file, tests } of catalog) {
    assert.ok(markdown.includes(`## \`test/${file}\``), `heading for ${file}`);
    for (const { name } of tests) {
      assert.ok(markdown.includes(name.replaceAll("`", "'")), `page carries "${name}"`);
    }
  }
});

test("catalog extraction handles nested trees, quote styles, and skips non-test files", () => {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-catalog-"));
  mkdirSync(join(root, "unit"), { recursive: true });
  mkdirSync(join(root, "integration"), { recursive: true });
  writeFileSync(join(root, "unit", "a.test.js"), [
    'test("double quoted behavior", () => {});',
    "test('single quoted behavior', () => {});",
    "test(`template literal behavior`, () => {});",
    "const notATest = 1;",
    "",
  ].join("\n"));
  writeFileSync(join(root, "integration", "empty.test.js"), "// no tests here\n");
  writeFileSync(join(root, "helpers.mjs"), 'test("helper is not a suite", () => {});\n');

  const catalog = collectTestCatalog(root);
  assert.deepEqual(catalog.map((c) => c.file), ["integration/empty.test.js", "unit/a.test.js"]);
  const [empty, a] = catalog;
  assert.deepEqual(empty.tests, []);
  assert.deepEqual(a.tests.map((t) => t.name), [
    "double quoted behavior",
    "single quoted behavior",
    "template literal behavior",
  ]);
  assert.deepEqual(a.tests.map((t) => t.line), [1, 2, 3]);

  const markdown = renderTestsMarkdown(catalog, {
    linkFor: (file, line) => `https://example.test/${file}#L${line}`,
  });
  assert.ok(!markdown.includes("empty.test.js"), "files without tests render no section");
  assert.ok(!markdown.includes("helper is not a suite"));
  assert.match(markdown, /3 tests across 1 files/);
  assert.ok(markdown.includes("[double quoted behavior](https://example.test/unit/a.test.js#L1)"));
  assert.ok(markdown.includes("## `test/unit/a.test.js`"));
});
