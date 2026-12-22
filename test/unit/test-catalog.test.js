// Contract tests for the Tests page catalog (scripts/test-catalog.mjs):
// the suite itself is the documentation source, organized into areas.
// Every test file must contribute unique extractable behavioral names
// and an area assignment, no area may point at a missing file, and the
// rendered page must carry every name under its area chapter.

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { collectTestCatalog, organizeTestCatalog, renderTestsMarkdown, TEST_AREAS } from "../../scripts/test-catalog.mjs";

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

test("every real test file is assigned to exactly one area and no assignment is stale", () => {
  const catalog = collectTestCatalog(repoTestRoot);
  const catalogued = new Set(catalog.map((entry) => entry.file));
  const assigned = TEST_AREAS.flatMap((area) => area.files);
  assert.equal(new Set(assigned).size, assigned.length, "no file is assigned twice");
  for (const file of assigned) {
    assert.ok(catalogued.has(file), `area assignment ${file} exists in the tree`);
    assert.ok(existsSync(join(repoTestRoot, file)), `area assignment ${file} exists on disk`);
  }
  const areas = organizeTestCatalog(catalog);
  assert.ok(!areas.some((area) => area.title === "Other tests"), "no unassigned files on the real tree");
  assert.deepEqual(
    areas.map((a) => a.title),
    TEST_AREAS.map((a) => a.title),
    "all documentation areas are present in taxonomy order",
  );
});

test("rendered Tests markdown carries every name under its area chapter", () => {
  const catalog = collectTestCatalog(repoTestRoot);
  const markdown = renderTestsMarkdown(catalog);
  assert.match(markdown, /^# Tests$/m);
  assert.match(markdown, /^## Contents$/m);
  assert.match(markdown, /^## Summary$/m);
  for (const { file, tests } of catalog) {
    assert.ok(markdown.includes(`### \`test/${file}\` (${tests.length} tests)`), `file section for ${file}`);
    for (const { name } of tests) {
      assert.ok(markdown.includes(name.replaceAll("`", "'")), `page carries "${name}"`);
    }
  }
  for (const area of TEST_AREAS) {
    assert.ok(markdown.includes(area.title), `chapter for ${area.title}`);
    assert.ok(markdown.includes(area.summary), `intro summary for ${area.title}`);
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
  assert.match(markdown, /holds 3 tests across 1 files/);
  assert.ok(markdown.includes("## 1. Other tests"), "unassigned files collect under Other tests");
  assert.ok(markdown.includes("[double quoted behavior](https://example.test/unit/a.test.js#L1)"));
  assert.ok(markdown.includes("### `test/unit/a.test.js` (3 tests)"));
});
