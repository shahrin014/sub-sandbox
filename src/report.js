// Session reports for blocked guarded commands.
//
// Events are appended to audit-events.ndjson as denials happen. Finalized
// session summaries live in session.json. The event log is authoritative, so
// reports survive shutdown that skips OpenCode plugin cleanup hooks.

import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { activeOpenCodeConfigDir } from "./paths.js";

const DEFAULT_MAX_COMMAND = 240;
const VALID_EMIT = new Set(["file", "stderr", "file+stderr"]);
const VALID_EMIT_ON = new Set(["turn", "session", "shutdown"]);
const EVENTS_FILE = "audit-events.ndjson";
const SUMMARY_FILE = "session.json";

export function defaultReportDir(env = process.env) {
  return join(activeOpenCodeConfigDir(env), ".sub-sandbox", "audit");
}

export function normalizeReportConfig(raw, { env = process.env, cwd = process.cwd() } = {}) {
  const disabled = raw === false;
  const input = raw && typeof raw === "object" ? raw : {};
  const enabled = disabled ? false : input.enabled !== false;
  const dirValue = typeof input.dir === "string" && input.dir.trim() ? input.dir.trim() : null;
  const dir = dirValue ? resolve(cwd, dirValue) : defaultReportDir(env);
  const emit = VALID_EMIT.has(input.emit) ? input.emit : "file";
  const emitOn = Array.isArray(input.emitOn)
    ? input.emitOn.filter((v) => VALID_EMIT_ON.has(v))
    : ["session", "shutdown"];
  const redactArgs = input.redactArgs !== false;
  const maxCommandLength = Number.isInteger(input.maxCommandLength) && input.maxCommandLength > 0
    ? input.maxCommandLength
    : DEFAULT_MAX_COMMAND;
  return { enabled, dir, emit, emitOn, redactArgs, maxCommandLength };
}

export function shimReportConfig(config) {
  return config?.enabled
    ? {
        enabled: true,
        dir: config.dir,
        redactArgs: config.redactArgs,
        maxCommandLength: config.maxCommandLength,
      }
    : { enabled: false };
}

export function safeSessionDirName(sessionID) {
  const value = typeof sessionID === "string" ? sessionID.trim() : "";
  if (!value || value === "." || value === ".." || value.includes("..")) return "unknown";
  if (!/^[A-Za-z0-9._-]+$/.test(value)) return "unknown";
  return value;
}

function sessionPaths(baseDir, sessionID) {
  const dirName = safeSessionDirName(sessionID);
  const sessionDir = join(baseDir, dirName);
  return {
    dirName,
    sessionDir,
    eventsFile: join(sessionDir, EVENTS_FILE),
    summaryFile: join(sessionDir, SUMMARY_FILE),
  };
}

function cleanText(config, value, max = config.maxCommandLength) {
  return truncate(redactText(value, config.redactArgs), max);
}

function truncate(text, max) {
  const value = String(text);
  if (value.length <= max) return value;
  if (max <= 3) return value.slice(0, max);
  return `${value.slice(0, max - 3)}...`;
}

function redactText(value, enabled) {
  let out = String(value);
  if (!enabled) return out;
  out = out.replace(/(--(?:token|password|passwd|secret|api-key|apikey)(?:=|\s+))("[^"]*"|'[^']*'|\S+)/gi, "$1[redacted]");
  out = out.replace(/([A-Za-z_][A-Za-z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD)[A-Za-z0-9_]*)=([^\s]+)/gi, "$1=[redacted]");
  out = out.replace(/(\bAuthorization:\s*)([^\n]+)/gi, "$1[redacted]");
  out = out.replace(/(https?:\/\/)([^\s/@:]+):([^\s/@]+)@/gi, "$1[redacted]@");
  return out;
}

function buildEvent(config, input) {
  const commandRaw = String(input.command ?? "");
  const command = cleanText(config, commandRaw);
  const commandNameRaw = input.commandName || commandRaw.trim().split(/\s+/)[0] || "unknown";
  const event = {
    version: 1,
    time: new Date().toISOString(),
    sessionID: typeof input.sessionID === "string" && input.sessionID ? input.sessionID : null,
    layer: input.layer ?? "unknown",
    command,
    commandName: cleanText(config, commandNameRaw, 120),
    cwd: input.cwd ? cleanText(config, input.cwd) : null,
    reasonCode: input.reasonCode ?? "denied",
    reason: cleanText(config, input.reason ?? "guard denied this command"),
  };
  if (Array.isArray(input.argv)) {
    event.argv = input.argv.map((a) => cleanText(config, a));
  }
  if (input.guard) event.guard = cleanText(config, input.guard);
  if (Array.isArray(input.subcommands)) {
    const denied = input.subcommands
      .filter((c) => c && c.status === "denied")
      .slice(0, 20)
      .map((c) => ({
        argv: Array.isArray(c.argv) ? c.argv.map((a) => cleanText(config, a)) : [],
        reasons: Array.isArray(c.reasons)
          ? c.reasons.slice(0, 10).map((r) => ({ code: r.code, message: cleanText(config, r.message ?? "") }))
          : [],
      }));
    if (denied.length) event.subcommands = denied;
  }
  return event;
}

// Append one denial event. Reporting must never throw into an enforcement hook.
export function appendReportEvent(rawConfig, input, opts = {}) {
  const config = normalizeReportConfig(rawConfig, opts);
  if (!config.enabled) return null;
  const event = buildEvent(config, input);
  const paths = sessionPaths(config.dir, event.sessionID);
  try {
    mkdirSync(paths.sessionDir, { recursive: true, mode: 0o700 });
    appendFileSync(paths.eventsFile, `${JSON.stringify(event)}\n`, { encoding: "utf8", mode: 0o600 });
    return event;
  } catch (e) {
    console.error(`[sub-sandbox] report write failed: ${e.message}`);
    return null;
  }
}

function readJsonObject(file) {
  if (!existsSync(file)) return null;
  try {
    const parsed = JSON.parse(readFileSync(file, "utf8"));
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

function listSessionDirs(root) {
  try {
    return readdirSync(root, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name);
  } catch {
    return [];
  }
}

function readEvents(file) {
  if (!existsSync(file)) return [];
  let text;
  try {
    text = readFileSync(file, "utf8");
  } catch {
    return [];
  }
  const events = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const value = JSON.parse(trimmed);
      if (value && typeof value === "object") events.push(value);
    } catch {
      // A torn tail or malformed line is skipped; valid earlier events remain usable.
    }
  }
  return events;
}

export function summarizeEvents(events, { sessionID = null, finalized = false } = {}) {
  const groups = new Map();
  let latest = null;
  let reportSessionID = sessionID;
  for (const event of events) {
    if (!event || typeof event !== "object") continue;
    if (!reportSessionID && typeof event.sessionID === "string" && event.sessionID) reportSessionID = event.sessionID;
    if (typeof event.time === "string" && (!latest || event.time > latest)) latest = event.time;
    const name = String(event.commandName || event.command || "unknown");
    const entry = groups.get(name) ?? { command: name, blocked: 0, reasons: [] };
    entry.blocked++;
    entry.reasons.push({
      time: event.time ?? null,
      layer: event.layer ?? null,
      command: event.command ?? name,
      reasonCode: event.reasonCode ?? "denied",
      reason: event.reason ?? "",
      ...(event.cwd ? { cwd: event.cwd } : {}),
      ...(event.guard ? { guard: event.guard } : {}),
    });
    groups.set(name, entry);
  }
  const commands = [...groups.values()].sort((a, b) => b.blocked - a.blocked || a.command.localeCompare(b.command));
  return {
    version: 1,
    sessionID: reportSessionID,
    finalized: Boolean(finalized),
    updatedAt: latest,
    blockedTotal: events.length,
    commands,
  };
}

function writeSummary(config, summary, paths) {
  const tmp = join(paths.sessionDir, `.${SUMMARY_FILE}.${process.pid}.${Date.now()}.tmp`);
  try {
    mkdirSync(paths.sessionDir, { recursive: true, mode: 0o700 });
    writeFileSync(tmp, `${JSON.stringify(summary, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
    renameSync(tmp, paths.summaryFile);
    return true;
  } catch (e) {
    console.error(`[sub-sandbox] report finalize failed: ${e.message}`);
    return false;
  }
}

function reportEmitMode(config) {
  return config.emit === "stderr" || config.emit === "file+stderr";
}

export function formatReport(summary) {
  const session = summary.sessionID || "unknown";
  const lines = [`[sub-sandbox] session ${session} blocked ${summary.blockedTotal} command(s)`];
  for (const group of summary.commands ?? []) {
    lines.push(`  ${group.command}: ${group.blocked} denied`);
    for (const reason of group.reasons ?? []) {
      const layer = reason.layer ? `  layer=${reason.layer}` : "";
      lines.push(`    ${reason.reasonCode}  ${reason.command}${layer}`);
    }
  }
  return lines.join("\n");
}

export function verdictReportFields(verdict) {
  const reasons = Array.isArray(verdict?.reasons) ? verdict.reasons : [];
  const first = reasons.find((r) => r.code !== "guard_match") ?? reasons[0];
  const deniedSub = verdict?.subcommands?.find((c) => c.status === "denied");
  const subGuard = deniedSub?.guard?.pattern ?? deniedSub?.guard?.sourcePattern;
  return {
    reasonCode: first?.code ?? "denied",
    reason: first?.message ?? "guard denied this command",
    commandName: deniedSub?.argv?.[0],
    guard: subGuard ?? first?.guard?.pattern ?? first?.guard?.sourcePattern,
    subcommands: verdict?.subcommands,
  };
}

export function createReporter(rawOptions, { env = process.env, cwd = process.cwd() } = {}) {
  const config = normalizeReportConfig(rawOptions, { env, cwd });

  function recordDenial(input = {}) {
    if (!config.enabled) return null;
    const verdict = input.verdict;
    let reasonCode = input.reasonCode;
    let reason = input.reason;
    let commandName = input.commandName;
    let guard = input.guard;
    let subcommands = input.subcommands;
    if (verdict) {
      const fields = verdictReportFields(verdict);
      reasonCode ??= fields.reasonCode;
      reason ??= fields.reason;
      commandName ??= fields.commandName;
      guard ??= fields.guard;
      subcommands ??= fields.subcommands;
    }
    return appendReportEvent(config, {
      ...input,
      commandName,
      guard,
      subcommands,
      reasonCode,
      reason,
    }, { env, cwd });
  }

  function flushSession(sessionID, { finalized = false, emitKind = null } = {}) {
    if (!config.enabled) return null;
    const paths = sessionPaths(config.dir, sessionID);
    const events = readEvents(paths.eventsFile);
    if (!events.length) return null;
    const summary = summarizeSessionEvents(events, sessionID, finalized);
    if (finalized) writeSummary(config, summary, paths);
    if (emitKind && reportEmitMode(config) && config.emitOn.includes(emitKind)) {
      console.error(formatReport(summary));
    }
    return summary;
  }

  function flushAll({ finalized = true, emitKind = null } = {}) {
    if (!config.enabled) return [];
    const summaries = [];
    for (const dirName of listSessionDirs(config.dir)) {
      if (finalized) {
        const existing = readJsonObject(join(config.dir, dirName, SUMMARY_FILE));
        if (existing?.finalized === true) continue;
      }
      const summary = flushSession(dirName, { finalized, emitKind });
      if (summary) summaries.push(summary);
    }
    return summaries;
  }

  return {
    config,
    shimConfig: shimReportConfig(config),
    recordDenial,
    flushSession,
    flushAll,
  };
}

function summarizeSessionEvents(events, sessionID, finalized) {
  return summarizeEvents(events, {
    sessionID: typeof sessionID === "string" && sessionID ? sessionID : events[0]?.sessionID ?? null,
    finalized,
  });
}

function readOneSession(rootDir, sessionID) {
  const paths = sessionPaths(rootDir, sessionID);
  const finalSummary = readJsonObject(paths.summaryFile);
  if (finalSummary) return finalSummary;
  const events = readEvents(paths.eventsFile);
  if (!events.length) return null;
  return summarizeSessionEvents(events, sessionID, false);
}

export function readSessionSummary({ dir, sessionID = null, latest = false } = {}) {
  const root = dir || defaultReportDir();
  if (sessionID) return readOneSession(root, sessionID);
  if (!latest) return null;
  const summaries = [];
  for (const dirName of listSessionDirs(root)) {
    const summary = readOneSession(root, dirName);
    if (summary) summaries.push(summary);
  }
  summaries.sort((a, b) => String(b.updatedAt ?? "").localeCompare(String(a.updatedAt ?? "")));
  return summaries[0] ?? null;
}
