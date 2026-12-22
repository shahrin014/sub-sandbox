import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { activeOpenCodeConfigDir } from "../../src/paths.js";
import {
  appendReportEvent,
  createReporter,
  defaultReportDir,
  formatReport,
  readSessionSummary,
  safeSessionDirName,
} from "../../src/report.js";

test("activeOpenCodeConfigDir honors OPENCODE_CONFIG_DIR precedence and fallbacks", () => {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-paths-"));
  const explicit = join(root, "shared", "opencode");
  assert.equal(
    activeOpenCodeConfigDir({
      OPENCODE_CONFIG_DIR: `  ${explicit}  `,
      XDG_CONFIG_HOME: join(root, "xdg"),
      HOME: join(root, "home"),
    }),
    resolve(explicit),
  );
  assert.equal(
    activeOpenCodeConfigDir({
      OPENCODE_CONFIG_DIR: "relative/opencode",
      XDG_CONFIG_HOME: join(root, "xdg"),
      HOME: join(root, "home"),
    }),
    resolve("relative/opencode"),
  );
  for (const value of ["", "   ", "\t\n"]) {
    assert.equal(
      activeOpenCodeConfigDir({ OPENCODE_CONFIG_DIR: value, XDG_CONFIG_HOME: join(root, "xdg"), HOME: join(root, "home") }),
      join(root, "xdg", "opencode"),
    );
  }
  assert.equal(
    activeOpenCodeConfigDir({ HOME: join(root, "home") }),
    join(root, "home", ".config", "opencode"),
  );
  assert.equal(
    defaultReportDir({ OPENCODE_CONFIG_DIR: explicit, HOME: join(root, "home") }),
    join(resolve(explicit), ".sub-sandbox", "audit"),
  );
});

test("reporter records redacted events, finalizes session.json, and reads summaries", () => {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-report-"));
  const dir = join(root, "audit");
  const report = createReporter(
    { dir, redactArgs: true, maxCommandLength: 80, emit: "file" },
    { cwd: root },
  );
  report.recordDenial({
    sessionID: "ses_report_1",
    layer: "shell.create.before",
    command: "mycommand --parameter=evil --token=supersecret MY_SECRET=hiddenvalue",
    cwd: root,
    verdict: {
      status: "denied",
      reasons: [{ code: "denied_by_guard", message: "matches deny guard mycommand" }],
      subcommands: [{
        status: "denied",
        argv: ["mycommand", "--parameter=evil"],
        reasons: [{ code: "denied_by_guard", message: "matches deny guard mycommand" }],
        guard: { pattern: "mycommand * --parameter=value1", source: "plugin options" },
      }],
    },
  });
  const eventsFile = join(dir, "ses_report_1", "audit-events.ndjson");
  assert.ok(existsSync(eventsFile));
  const raw = readFileSync(eventsFile, "utf8").trim();
  assert.match(raw, /--token=\[redacted\]/);
  assert.match(raw, /MY_SECRET=\[redacted\]/);
  assert.doesNotMatch(raw, /supersecret|hiddenvalue/);
  const event = JSON.parse(raw);
  assert.equal(event.layer, "shell.create.before");
  assert.equal(event.commandName, "mycommand");
  assert.equal(event.reasonCode, "denied_by_guard");

  const summary = report.flushSession("ses_report_1", { finalized: true, emitKind: "session" });
  assert.equal(summary.blockedTotal, 1);
  assert.equal(summary.finalized, true);
  assert.equal(summary.commands[0].command, "mycommand");
  assert.equal(summary.commands[0].blocked, 1);
  assert.ok(existsSync(join(dir, "ses_report_1", "session.json")));

  const readBack = readSessionSummary({ dir, sessionID: "ses_report_1" });
  assert.equal(readBack.blockedTotal, 1);
  assert.equal(readBack.finalized, true);
  assert.equal(readSessionSummary({ dir, latest: true }).sessionID, "ses_report_1");
  assert.match(formatReport(readBack), /session ses_report_1 blocked 1 command/);
  assert.match(formatReport(readBack), /denied_by_guard/);
});

test("appendReportEvent writes alias events and folds live logs without session.json", () => {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-report-alias-"));
  const dir = join(root, "audit");
  const cfg = { enabled: true, dir, redactArgs: true, maxCommandLength: 120 };
  appendReportEvent(cfg, {
    sessionID: "../../bad",
    layer: "alias",
    command: "mycommand",
    commandName: "mycommand",
    argv: ["mycommand", "--parameter=evil"],
    cwd: root,
    reasonCode: "denied_by_guard",
    reason: "alias denial",
  });
  assert.equal(safeSessionDirName("../../bad"), "unknown");
  assert.ok(existsSync(join(dir, "unknown", "audit-events.ndjson")));
  const summary = readSessionSummary({ dir, sessionID: "unknown" });
  assert.equal(summary.finalized, false);
  assert.equal(summary.blockedTotal, 1);
  assert.equal(summary.commands[0].reasons[0].layer, "alias");
});

test("disabled reporting writes nothing and write failures do not throw", () => {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-report-off-"));
  const dir = join(root, "audit");
  const off = createReporter({ enabled: false, dir }, { cwd: root });
  assert.equal(off.recordDenial({ sessionID: "s", layer: "alias", command: "x", cwd: root }), null);
  assert.equal(existsSync(join(dir, "s", "audit-events.ndjson")), false);

  const blocker = join(root, "not-a-dir");
  writeFileSync(blocker, "file");
  assert.doesNotThrow(() => appendReportEvent({ enabled: true, dir: blocker }, {
    sessionID: "s", layer: "alias", command: "x", cwd: root,
  }));
});

test("event text truncation handles tiny and ordinary maxima", () => {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-report-truncate-"));
  const tiny = appendReportEvent(
    { enabled: true, dir: join(root, "a"), maxCommandLength: 3, redactArgs: false },
    { sessionID: "s", layer: "alias", command: "abcdef", commandName: "abcdef", cwd: root },
  );
  assert.equal(tiny.command, "abc");
  const ordinary = appendReportEvent(
    { enabled: true, dir: join(root, "b"), maxCommandLength: 10, redactArgs: false },
    { sessionID: "s", layer: "alias", command: "abcdefghijklmnop", commandName: "abcdefghijklmnop", cwd: root },
  );
  assert.equal(ordinary.command, "abcdefg...");
});

test("reporter tolerates unreadable report stores and malformed stored lines", () => {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-report-broken-"));
  const blocker = join(root, "not-a-dir");
  writeFileSync(blocker, "file");
  const brokenStore = createReporter({ enabled: true, dir: join(blocker, "audit") }, { cwd: root });
  assert.deepEqual(brokenStore.flushAll({ finalized: true }), [], "listSessionDirs failure folds to an empty list");

  const dir = join(root, "audit");
  const sessionDir = join(dir, "ses_broken");
  mkdirSync(join(sessionDir, "audit-events.ndjson"), { recursive: true });
  const reporter = createReporter({ enabled: true, dir }, { cwd: root });
  assert.equal(reporter.flushSession("ses_broken"), null, "events file that cannot be read folds to no events");

  const tornDir = join(dir, "ses_torn");
  mkdirSync(tornDir, { recursive: true });
  const good = JSON.stringify({
    time: "2026-01-01T00:00:00.000Z", sessionID: "ses_torn", layer: "alias",
    command: "tool --x", commandName: "tool", cwd: root, reasonCode: "denied", reason: "no",
  });
  writeFileSync(join(tornDir, "audit-events.ndjson"), `not json at all\n${good}\n{"truncated":`);
  const summary = readSessionSummary({ dir, sessionID: "ses_torn" });
  assert.equal(summary.blockedTotal, 1, "malformed lines are skipped, valid lines remain");
});

test("finalize tolerates a corrupt existing summary and reports a failed summary write", () => {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-report-corrupt-"));
  const dir = join(root, "audit");
  const reporter = createReporter({ enabled: true, dir }, { cwd: root });
  reporter.recordDenial({ sessionID: "ses_c", layer: "alias", command: "tool --x", commandName: "tool", cwd: root });
  writeFileSync(join(dir, "ses_c", "session.json"), "not json");
  const summaries = reporter.flushAll({ finalized: true });
  assert.equal(summaries.length, 1);
  assert.equal(JSON.parse(readFileSync(join(dir, "ses_c", "session.json"), "utf8")).finalized, true);

  const blockedDir = join(root, "blocked");
  const blockedReporter = createReporter({ enabled: true, dir: blockedDir }, { cwd: root });
  blockedReporter.recordDenial({ sessionID: "ses_b", layer: "alias", command: "tool --x", commandName: "tool", cwd: root });
  mkdirSync(join(blockedDir, "ses_b", "session.json"), { recursive: true });
  const originalError = console.error;
  const logged = [];
  console.error = (...args) => logged.push(args.join(" "));
  try {
    const summary = blockedReporter.flushSession("ses_b", { finalized: true });
    assert.equal(summary.blockedTotal, 1, "summary is still returned when the write fails");
  } finally {
    console.error = originalError;
  }
  assert.ok(logged.some((line) => line.includes("report finalize failed")), logged.join("\n"));
});

test("reporter emits summaries to stderr when configured", () => {
  const root = mkdtempSync(join(tmpdir(), "sub-sandbox-report-emit-"));
  const dir = join(root, "audit");
  const reporter = createReporter({ enabled: true, dir, emit: "file+stderr", emitOn: ["session"] }, { cwd: root });
  reporter.recordDenial({ sessionID: "ses_e", layer: "alias", command: "tool --x", commandName: "tool", cwd: root });
  const originalError = console.error;
  const logged = [];
  console.error = (...args) => logged.push(args.join(" "));
  try {
    reporter.flushSession("ses_e", { finalized: false, emitKind: "session" });
  } finally {
    console.error = originalError;
  }
  assert.ok(logged.some((line) => line.includes("ses_e blocked 1")), logged.join("\n"));
});
