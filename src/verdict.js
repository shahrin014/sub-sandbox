// Shared verdict denial handling.
//
// Hooks report through the runtime reporter and throw the returned error;
// the PATH alias runner reports through its serialized report config and
// converts the same error into exit code 126. Reason extraction and message
// formatting live here so every layer records identical denial details.

import { appendReportEvent, verdictReportFields } from "./report.js";

export function verdictMessage(verdict) {
  const { reasonCode, reason } = verdictReportFields(verdict);
  return `[sub-sandbox] denied (${reasonCode}): ${reason}`;
}

// Record a denied verdict and return the report event (or null when reporting
// is disabled or the verdict was not denied). Reporting failures never change
// the denial decision.
export function recordVerdict(verdict, details = {}) {
  if (!verdict || verdict.status !== "denied") return null;
  const { reporter, report, ...input } = details;
  try {
    if (reporter && typeof reporter.recordDenial === "function") {
      return reporter.recordDenial({ verdict, ...input });
    }
    if (!report) return null;
    const fields = verdictReportFields(verdict);
    return appendReportEvent(report, {
      ...input,
      commandName: input.commandName ?? fields.commandName,
      guard: input.guard ?? fields.guard,
      subcommands: input.subcommands ?? fields.subcommands,
      reasonCode: input.reasonCode ?? fields.reasonCode,
      reason: input.reason ?? fields.reason,
    }, { cwd: input.cwd });
  } catch {
    return null;
  }
}

// Return the denial error for a denied verdict, or null when the verdict
// allows execution. Callers decide whether to throw (hooks) or exit 126 (shim).
export function applyVerdict(verdict, details = {}) {
  if (!verdict || verdict.status !== "denied") return null;
  recordVerdict(verdict, details);
  return new Error(verdictMessage(verdict));
}
