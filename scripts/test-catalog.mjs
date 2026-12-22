// Test catalog: the single mechanism that turns the test suite into
// documentation. collectTestCatalog() walks a test tree and records
// every test() name with its line number. organizeTestCatalog() sorts
// files into documentation areas (TEST_AREAS below).
// renderTestsMarkdown() turns the organized catalog into the Tests
// page the Pages build publishes: a contents list, a summary table,
// and one chapter per area with an intro, then tests grouped by file.
//
// Test names are the documentation contract: a name that cannot be
// extracted here does not appear on the page, and the catalog tests
// (test/unit/test-catalog.test.js) fail the suite when a test file
// contributes no names, repeats a name within one file, or is not
// assigned to an area. Write test names as behavioral statements
// ("denies X when Y"), not labels.

import { join } from "node:path";
import { readFileSync, readdirSync } from "node:fs";

const TEST_NAME_RE = /^\s*test\s*\(\s*(?:"([^"]*)"|'([^']*)'|`([^`]*)`)/;

// Documentation areas in reading order. Every test file in the tree
// belongs to exactly one area; add new files here when they appear.
export const TEST_AREAS = [
  {
    title: "Shell parsing and guard evaluation",
    summary: "How shell command lines are parsed, unwrapped, and checked against compiled guards: wrappers, substitutions, required flags, dynamic tokens, and fail-closed parse errors.",
    files: ["unit/shell.test.js", "unit/guard.test.js"],
  },
  {
    title: "HTTP method permissions",
    summary: "How method annotations on webfetch permissions are parsed, compiled into domain and path endpoint rules, merged into nono profiles, and evaluated by why-http.",
    files: ["unit/http.test.js"],
  },
  {
    title: "Configuration loading and JSONC",
    summary: "Where guards and HTTP policies come from: plugin options, nono-shaped profiles, and OpenCode permission files, including JSONC comment association and fail-closed configuration errors.",
    files: ["unit/config.test.js", "unit/jsonc.test.js"],
  },
  {
    title: "Nono profile export and import",
    summary: "Translation between sub-sandbox guards and nono profiles in both directions, including matcher approximation notes and behavior scenarios compared against nono evaluation order.",
    files: ["unit/nono.test.js", "unit/nono-translation.test.js", "unit/nono-behavior.test.js", "unit/nono-permutations.test.js"],
  },
  {
    title: "Runtime, hooks, and plugin tools",
    summary: "The shared runtime context behind both plugin APIs: permission, tool, and shell enforcement layers, read-only tools, session events, and misconfiguration behavior.",
    files: ["unit/architecture.test.js", "integration/plugin.test.js"],
  },
  {
    title: "Session reports",
    summary: "How blocked commands are recorded as audit events, redacted, summarized, and read back through the report API and CLI.",
    files: ["unit/report.test.js"],
  },
  {
    title: "PATH alias for shell scripts",
    summary: "The shim directory injected into PATH: wrapper generation, the alias runner evaluating the final argv, and script invocation behavior end to end.",
    files: ["unit/shims.test.js", "integration/shims.test.js"],
  },
  {
    title: "CLI commands",
    summary: "The sub-sandbox CLI as a subprocess: why, why-http, export, guards, and report commands with their exit codes.",
    files: ["integration/cli.test.js"],
  },
  {
    title: "Gated real-binary suites",
    summary: "Suites that run only when pointed at real nono or OpenCode binaries: exported profiles validated by real nono, and shell requests driven through real OpenCode servers. Without the binary variables these suites skip cleanly.",
    files: ["integration/nono-binary.test.js", "integration/opencode-binary.test.js"],
  },
  {
    title: "Test documentation catalog",
    summary: "The contract that keeps this page complete: every test file contributes unique extractable behavioral names, assigned to an area, and the rendered page carries all of them.",
    files: ["unit/test-catalog.test.js"],
  },
];

export const OTHER_AREA_TITLE = "Other tests";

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

// Sort catalogued files into documentation areas. Files with no area
// assignment collect under OTHER_AREA_TITLE so the page stays complete
// for foreign trees; the real tree assigns every file (contract test).
export function organizeTestCatalog(catalog) {
  const byFile = new Map(catalog.map((entry) => [entry.file, entry]));
  const areas = TEST_AREAS.map((area) => ({
    title: area.title,
    summary: area.summary,
    files: area.files.filter((file) => byFile.has(file)).map((file) => byFile.get(file)),
  })).filter((area) => area.files.length > 0);
  const assigned = new Set(areas.flatMap((area) => area.files.map((f) => f.file)));
  const other = catalog.filter((entry) => !assigned.has(entry.file));
  if (other.length) {
    areas.push({
      title: OTHER_AREA_TITLE,
      summary: "Test files without an area assignment in scripts/test-catalog.mjs.",
      files: other,
    });
  }
  return areas;
}

function slugifyHeading(text) {
  return text.toLowerCase().trim().replace(/[^\w\s-]/g, "").replace(/\s+/g, "-");
}

function countTests(area) {
  return area.files.reduce((sum, f) => sum + f.tests.length, 0);
}

export function renderTestsMarkdown(catalog, { linkFor = null } = {}) {
  const areas = organizeTestCatalog(catalog);
  const withTests = areas.filter((area) => countTests(area) > 0);
  const total = withTests.reduce((sum, area) => sum + countTests(area), 0);
  const fileCount = withTests.reduce((sum, area) => sum + area.files.filter((f) => f.tests.length).length, 0);

  const headingFor = (area, index) => `${index + 1}. ${area.title}`;
  const contents = withTests
    .map((area, index) => `- [${headingFor(area, index)}](#${slugifyHeading(headingFor(area, index))}) — ${countTests(area)} tests`)
    .join("\n");
  const summaryRows = withTests
    .map((area, index) => `| [${headingFor(area, index)}](#${slugifyHeading(headingFor(area, index))}) | ${countTests(area)} | ${area.files.filter((f) => f.tests.length).length} |`)
    .join("\n");

  const chapters = withTests.map((area, index) => {
    const fileSections = area.files
      .filter((f) => f.tests.length)
      .map((f) => {
        const items = f.tests.map(({ name, line }) => {
          const label = name.replaceAll("`", "'");
          const link = linkFor ? linkFor(f.file, line) : null;
          return link ? `- [${label}](${link})` : `- ${label}`;
        });
        return `### \`test/${f.file}\` (${f.tests.length} tests)\n\n${items.join("\n")}`;
      });
    return [`## ${headingFor(area, index)}`, "", area.summary, "", ...fileSections].join("\n");
  });

  return [
    "# Tests",
    "",
    "This page is the test suite written as documentation: every test name in the tree, organized by the behavior area it specifies. Names are the behavioral statements from the test sources; each one links to its source line.",
    "",
    `The suite holds ${total} tests across ${fileCount} files in three layers. Unit suites exercise behavior in isolation with no network and no installed binaries. Integration suites drive the plugin host flows and the CLI or alias runner as subprocesses. Gated suites at the end run against real nono or OpenCode binaries when pointed at them, and skip cleanly otherwise. The [feature map](docs/feature-map.md) maps each area to its source symbols and entry points, and the [coverage report](coverage/index.html) shows the annotated sources behind every name.`,
    "",
    "## Contents",
    "",
    contents,
    "",
    "## Summary",
    "",
    "| Area | Tests | Files |",
    "|---|---|---|",
    summaryRows,
    "",
    ...chapters,
    "",
  ].join("\n");
}
