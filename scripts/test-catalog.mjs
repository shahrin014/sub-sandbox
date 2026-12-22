// Test catalog: the single mechanism that turns the test suite into
// documentation. collectTestCatalog() walks a test tree and records
// every test() name with its line number; renderTestsMarkdown() turns
// that catalog into the Tests page the Pages build publishes.
//
// Test names are the documentation contract: a name that cannot be
// extracted here does not appear on the page, and the catalog tests
// (test/unit/test-catalog.test.js) fail the suite when a test file
// contributes no names or repeats a name within one file. Write test
// names as behavioral statements ("denies X when Y"), not labels.

import { join } from "node:path";
import { readFileSync, readdirSync } from "node:fs";

const TEST_NAME_RE = /^\s*test\s*\(\s*(?:"([^"]*)"|'([^']*)'|`([^`]*)`)/;

export function collectTestCatalog(testRoot) {
  const files = readdirSync(testRoot, { recursive: true })
    .filter((entry) => String(entry).endsWith(".test.js"))
    .map((entry) => String(entry).split("\\").join("/"))
    .sort();
  return files.map((file) => {
    const lines = readFileSync(join(testRoot, file), "utf8").split("\n");
    const tests = [];
    lines.forEach((line, index) => {
      const match = TEST_NAME_RE.exec(line);
      if (!match) return;
      const name = (match[1] ?? match[2] ?? match[3] ?? "").replace(/\s+/g, " ").trim();
      if (name) tests.push({ name, line: index + 1 });
    });
    return { file, tests };
  });
}

export function renderTestsMarkdown(catalog, { linkFor = null } = {}) {
  const sections = [];
  let total = 0;
  for (const { file, tests } of catalog) {
    if (!tests.length) continue;
    total += tests.length;
    const items = tests.map(({ name, line }) => {
      const label = name.replaceAll("`", "'");
      const link = linkFor ? linkFor(file, line) : null;
      return link ? `- [${label}](${link})` : `- ${label}`;
    });
    sections.push(`## \`test/${file}\`\n\n${items.join("\n")}`);
  }
  return [
    "# Tests",
    "",
    `${total} tests across ${sections.length} files, generated from the test sources at build time.`,
    "Gated real-binary suites skip unless their binary environment variables are set; see the test level map in the [feature map](docs/feature-map.md) and the annotated sources in the [coverage report](coverage/index.html).",
    "",
    ...sections,
    "",
  ].join("\n");
}
