import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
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
