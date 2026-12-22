#!/usr/bin/env node
// sub-sandbox CLI: `why` (guard check, nono-why style) and `export`
// (guards -> nono profile JSON). Exit codes: 0 allowed, 1 denied, 2 usage/config.

import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { loadGuardConfig } from "../src/config.js";
import { evaluateCommandString, formatWhy, describeGuard } from "../src/guard.js";
import {
  describeHttpPolicy,
  evaluateHttp,
  formatWhyHttp,
  normalizeHttpMethod,
  parseHttpRequestUrl,
} from "../src/http.js";
import { exportNonoProfile } from "../src/nono.js";
import { defaultReportDir, formatReport, readSessionSummary } from "../src/report.js";

function usage() {
  return `usage:
  sub-sandbox why [--profile=<path>] [--guard=<pattern>]... [--unmatched=allow|deny] [--json] (--command=<cmdline> | -- <argv...>)
  sub-sandbox why-http --method=<method> --url=<url> [--json] [--from-permissions=true|false]
  sub-sandbox export [--profile=<path>] [--guard=<pattern>]... [--name=<profile-name>] [--out=<path>] [--from-permissions=true]
  sub-sandbox guards [--profile=<path>] [--guard=<pattern>]...
  sub-sandbox report [--session=<id>] [--latest] [--json] [--dir=<path>]`;
}

function parseArgs(argv) {
  const out = { positional: [], flags: {}, guardFlags: [] };
  let afterSeparator = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (afterSeparator) {
      out.positional.push(a);
      if (a.startsWith("--guard=")) out.guardFlags.push(a.slice("--guard=".length));
      continue;
    }
    if (a === "--") { afterSeparator = true; continue; }
    if (a.startsWith("--")) {
      if (a.startsWith("--guard=")) out.guardFlags.push(a.slice("--guard=".length));
      const eq = a.indexOf("=");
      if (eq !== -1) out.flags[a.slice(2, eq)] = a.slice(eq + 1);
      else if (i + 1 < argv.length && !argv[i + 1].startsWith("--") && argv[i + 1] !== "--") out.flags[a.slice(2)] = argv[++i];
      else out.flags[a.slice(2)] = true;
    } else out.positional.push(a);
  }
  return out;
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === "--help" || cmd === "-h") {
    console.log(usage());
    return cmd ? 0 : 2;
  }
  const { positional, flags, guardFlags } = parseArgs(rest);

  if (cmd === "report") {
    const reportDir = typeof flags.dir === "string" ? resolve(process.cwd(), flags.dir) : defaultReportDir(process.env);
    const sessionID = typeof flags.session === "string" ? flags.session : null;
    const summary = readSessionSummary({ dir: reportDir, sessionID, latest: !sessionID });
    if (!summary) {
      console.error(`sub-sandbox: no session report found in ${reportDir}`);
      return 1;
    }
    if (flags.json === true) console.log(JSON.stringify(summary, null, 2));
    else console.log(formatReport(summary));
    return 0;
  }

  const options = {};
  if (flags.profile) options.profile = flags.profile;
  if (guardFlags.length) options.guards = guardFlags;
  if (flags.unmatched) options.unmatched = flags.unmatched;
  // why-http reads annotated webfetch permissions as its only policy
  // source, so it loads opencode permissions unless explicitly disabled.
  options.fromPermissions = flags["from-permissions"] === "false"
    ? false
    : flags["from-permissions"] === "true" || cmd === "why-http";

  const loaded = loadGuardConfig({ options, cwd: process.cwd() });
  if (loaded.errors.length) {
    for (const e of loaded.errors) console.error(`sub-sandbox: ${e}`);
    return 2;
  }
  for (const w of loaded.warnings) console.error(`sub-sandbox: warning: ${w}`);

  if (cmd === "why-http") {
    const methodArg = typeof flags.method === "string" ? flags.method : positional[0];
    const urlArg = typeof flags.url === "string" ? flags.url : (typeof flags.method === "string" ? positional[0] : positional[1]);
    if (typeof methodArg !== "string" || !methodArg || typeof urlArg !== "string" || !urlArg) {
      console.error(usage());
      return 2;
    }
    try {
      normalizeHttpMethod(methodArg);
      parseHttpRequestUrl(urlArg);
    } catch (e) {
      console.error(`sub-sandbox: ${e.message}`);
      return 2;
    }
    const verdict = evaluateHttp(loaded.httpPolicies, methodArg, urlArg);
    console.log(formatWhyHttp(verdict, { json: flags.json === true }));
    return verdict.status === "denied" ? 1 : 0;
  }
  if (cmd === "why") {
    let commandLine;
    if (typeof flags.command === "string") commandLine = flags.command;
    else if (positional.length) commandLine = positional.join(" ");
    else { console.error(usage()); return 2; }
    const verdict = evaluateCommandString(commandLine, loaded.guards, { unmatched: loaded.unmatched, cwd: process.cwd() });
    console.log(formatWhy(commandLine, verdict, { json: flags.json === true }));
    return verdict.status === "denied" ? 1 : 0;
  }
  if (cmd === "export") {
    const { profile, notes, errors: exportErrors } = exportNonoProfile({
      guards: loaded.guards,
      baseProfile: loaded.profiles[0] ?? null,
      profileName: typeof flags.name === "string" ? flags.name : null,
      httpPolicies: loaded.httpPolicies,
    });
    for (const n of notes) console.error(`sub-sandbox: export note: ${n}`);
    if (exportErrors?.length) {
      for (const e of exportErrors) console.error(`sub-sandbox: export error: ${e}`);
      return 2;
    }
    const text = JSON.stringify(profile, null, 2) + "\n";
    if (typeof flags.out === "string" && flags.out) writeFileSync(flags.out, text);
    else process.stdout.write(text);
    return 0;
  }
  if (cmd === "guards") {
    console.log(JSON.stringify({
      unmatched: loaded.unmatched,
      sources: loaded.sources,
      warnings: loaded.warnings,
      guards: loaded.guards.map((g) => describeGuard(g)),
      httpPolicies: loaded.httpPolicies.map((p) => describeHttpPolicy(p)),
    }, null, 2));
    return 0;
  }
  console.error(`sub-sandbox: unknown subcommand "${cmd}"\n${usage()}`);
  return 2;
}

process.exitCode = await main();
