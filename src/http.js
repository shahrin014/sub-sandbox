// HTTP method permissions derived from webfetch permission annotations.
//
// An annotated rule in opencode.json(c) looks like:
//
//   { "action": "webfetch", "resource": "https://api.example.com/v1/**",
//     "effect": "allow" /* method: { GET: "allow", POST: "deny" } */ }
//
// (or with the block comment immediately before the permission object).
// Ordinary JSONC handling ignores comments; sub-sandbox deliberately
// reads this one annotation form as policy input. The compiled form is
// a nono profile network entry:
//
//   { "domain": "api.example.com",
//     "endpoint_policy": {
//       "deny": [{ "method": "POST", "path": "/v1/**" }],
//       "allow": [{ "method": "GET", "path": "/v1/**" }],
//       "default": { "decision": "deny" } } }
//
// Unlisted methods default to deny. nono evaluates endpoint rules in
// deny -> approve -> allow -> default order; the generated policy uses
// no approve rules. Enforcement for clients other than OpenCode's
// built-in fetch (curl, wget, scripts) happens in nono's network proxy
// when the agent runs under `nono run` with network filtering enabled;
// the PATH alias mechanism cannot see network traffic.

export class HttpPolicyError extends Error {}

// ---------------------------------------------------------------------------
// Method annotation syntax

const METHOD_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

// An annotation is a block comment whose trimmed content starts with the
// word "method" followed by ":" and a "{" map, or by "{" alone (a
// malformed annotation, reported by the parser). Prose comments that
// merely start with the word "method" are ordinary comments.
export function isMethodAnnotation(content) {
  return /^\s*method\b\s*(?::\s*\{|\{)/.test(String(content));
}

export function normalizeHttpMethod(method, label = "HTTP method") {
  const raw = String(method ?? "").trim();
  if (!raw || !METHOD_TOKEN_RE.test(raw)) {
    throw new HttpPolicyError(`${label} "${method}" is not a valid HTTP method token`);
  }
  if (raw.includes("*")) {
    throw new HttpPolicyError(`${label} "${method}" must name a concrete method; the "*" wildcard is not supported in a method annotation`);
  }
  return raw.toUpperCase();
}

// Parse the content of a /* method: { ... } */ comment into a map of
// normalized method -> "allow" | "deny", keys sorted. Throws
// HttpPolicyError with an actionable message on malformed input.
export function parseMethodAnnotation(content, label = "method annotation") {
  const text = String(content);
  let i = 0;
  const fail = (msg) => { throw new HttpPolicyError(`${label}: ${msg}`); };
  const skipWs = () => { while (i < text.length && /\s/.test(text[i])) i++; };
  const readQuoted = () => {
    const quote = text[i];
    const end = text.indexOf(quote, i + 1);
    if (end === -1) fail(`unterminated quoted string in ${JSON.stringify(text.trim())}`);
    const value = text.slice(i + 1, end);
    i = end + 1;
    return value;
  };

  skipWs();
  if (!text.startsWith("method", i)) fail(`expected "method" in ${JSON.stringify(text.trim())}`);
  i += "method".length;
  skipWs();
  if (text[i] !== ":") fail(`expected ':' after "method" in ${JSON.stringify(text.trim())}`);
  i++;
  skipWs();
  if (text[i] !== "{") fail(`expected '{' after "method:" in ${JSON.stringify(text.trim())}`);
  i++;

  const methods = {};
  for (;;) {
    skipWs();
    if (i >= text.length) fail("unterminated method map; expected '}'");
    if (text[i] === "}") { i++; break; }
    let methodRaw;
    if (text[i] === '"' || text[i] === "'") methodRaw = readQuoted();
    else {
      const m = /^[^\s,:{}]+/.exec(text.slice(i));
      if (!m) fail(`expected a method name at ${JSON.stringify(text.slice(i, i + 16))}`);
      methodRaw = m[0];
      i += m[0].length;
    }
    let method;
    try {
      method = normalizeHttpMethod(methodRaw, "method name");
    } catch (e) {
      fail(e.message);
    }
    if (Object.hasOwn(methods, method)) fail(`duplicate method "${method}" in method map`);
    skipWs();
    if (text[i] !== ":") fail(`expected ':' after method "${method}"`);
    i++;
    skipWs();
    if (text[i] !== '"' && text[i] !== "'") fail(`expected a quoted "allow" or "deny" value for method "${method}"`);
    const decision = readQuoted().toLowerCase();
    if (decision !== "allow" && decision !== "deny") {
      fail(`method "${method}" must be "allow" or "deny"`);
    }
    methods[method] = decision;
    skipWs();
    if (text[i] === ",") { i++; continue; }
    if (text[i] === "}") { i++; break; }
    fail(`expected ',' or '}' after method "${method}" in method map`);
  }
  skipWs();
  if (i < text.length) fail(`trailing characters after method map: ${JSON.stringify(text.slice(i))}`);
  const keys = Object.keys(methods).sort();
  if (!keys.length) fail(`method map is empty; list at least one method with "allow" or "deny"`);
  const sorted = {};
  for (const k of keys) sorted[k] = methods[k];
  return sorted;
}

// ---------------------------------------------------------------------------
// URL resource decomposition

const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;

function validateDomain(host, label) {
  const domain = host.toLowerCase().replace(/\.$/, "");
  if (!domain) throw new HttpPolicyError(`${label}: URL resource has no host`);
  if (domain.includes("%")) throw new HttpPolicyError(`${label}: percent-encoded hosts are not supported in URL resource host "${host}"`);
  const labels = domain.split(".");
  if (labels.some((l) => l === "")) throw new HttpPolicyError(`${label}: URL resource host "${host}" has an empty label`);
  const wildcards = labels.filter((l) => l === "*").length;
  if (wildcards > 1) throw new HttpPolicyError(`${label}: URL resource host "${host}" uses more than one "*" label; use at most one wildcard label`);
  for (const l of labels) {
    if (l === "*") continue;
    if (l.includes("*")) {
      throw new HttpPolicyError(`${label}: URL resource host "${host}" uses a partial-label wildcard "${l}"; a wildcard must occupy a whole label`);
    }
    if (!HOST_LABEL_RE.test(l)) {
      throw new HttpPolicyError(`${label}: URL resource host "${host}" has invalid host label "${l}"`);
    }
  }
  if (wildcards === 1) {
    const others = labels.length - 1;
    if (labels[0] === "*") {
      if (others < 2) {
        throw new HttpPolicyError(`${label}: URL resource host "${host}" is too broad; a leading "*." must be followed by at least two labels`);
      }
    } else if (others < 2) {
      throw new HttpPolicyError(`${label}: URL resource host "${host}" is too broad; a wildcard label needs at least two other labels`);
    }
  }
  return domain;
}

function validatePathPattern(path, label) {
  if (path.includes("?") || path.includes("#")) {
    throw new HttpPolicyError(`${label}: URL resource path "${path}" must not contain a query or fragment; annotate the path pattern only`);
  }
  if (path.includes("\\")) {
    throw new HttpPolicyError(`${label}: URL resource path "${path}" must not contain backslashes`);
  }
  if (path.includes("//")) {
    throw new HttpPolicyError(`${label}: URL resource path "${path}" contains an empty segment`);
  }
  const segments = path.split("/").slice(1);
  for (let idx = 0; idx < segments.length; idx++) {
    const seg = segments[idx];
    if (seg === "") continue; // trailing slash (empty segments elsewhere are rejected by the "//" check above)
    if (seg === "." || seg === "..") {
      throw new HttpPolicyError(`${label}: URL resource path "${path}" contains a "${seg}" segment, which is not supported`);
    }
    if (seg.includes("*") && seg !== "*" && seg !== "**") {
      throw new HttpPolicyError(`${label}: URL resource path "${path}" uses partial-segment glob "${seg}"; nono path globs support whole-segment "*" and trailing "**" only`);
    }
    if (seg === "**" && idx !== segments.length - 1) {
      throw new HttpPolicyError(`${label}: URL resource path "${path}" uses "**" outside the final segment; "**" must be the last path segment`);
    }
  }
  return path;
}

// Decompose a webfetch URL resource pattern into the {domain, path}
// pair a nono endpoint rule needs. Unsupported or ambiguous forms are
// rejected rather than broadened to a wider host or path.
export function compileHttpResource(resource, label = "webfetch permission") {
  if (typeof resource !== "string" || !resource.trim()) {
    throw new HttpPolicyError(`${label}: resource must be an http(s) URL string to carry a method annotation`);
  }
  if (/\s/.test(resource)) {
    throw new HttpPolicyError(`${label}: URL resource "${resource}" must not contain whitespace`);
  }
  const schemeMatch = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//.exec(resource);
  if (!schemeMatch) {
    throw new HttpPolicyError(`${label}: resource "${resource}" is not an http(s) URL; a method annotation requires a URL resource such as "https://api.example.com/v1/**"`);
  }
  const scheme = schemeMatch[1].toLowerCase();
  if (scheme !== "http" && scheme !== "https") {
    throw new HttpPolicyError(`${label}: resource "${resource}" uses unsupported scheme "${scheme}"; only http and https URL resources can carry a method annotation`);
  }
  const rest = resource.slice(schemeMatch[0].length);
  const authorityEnd = rest.search(/[/?#]/);
  const authority = authorityEnd === -1 ? rest : rest.slice(0, authorityEnd);
  const afterAuthority = authorityEnd === -1 ? "" : rest.slice(authorityEnd);
  if (authority.startsWith("[")) {
    throw new HttpPolicyError(`${label}: resource "${resource}" uses an IP-literal host, which is not supported in a method annotation URL`);
  }
  if (authority.includes("@")) {
    throw new HttpPolicyError(`${label}: resource "${resource}" contains userinfo, which is not supported in a method annotation URL`);
  }
  if (authority.includes(":")) {
    throw new HttpPolicyError(`${label}: resource "${resource}" contains a port, which nono endpoint rules cannot express; remove the port or drop the annotation`);
  }
  const domain = validateDomain(authority, label);
  let path;
  if (afterAuthority === "") path = "/";
  else if (afterAuthority.startsWith("/")) path = afterAuthority;
  else {
    throw new HttpPolicyError(`${label}: resource "${resource}" must not contain a query or fragment; annotate the path pattern only`);
  }
  validatePathPattern(path, label);
  return { domain, path };
}

// ---------------------------------------------------------------------------
// Policy objects: {resource, domain, path, methods, source, resources, sources}

// Merge annotated policies deterministically. Policies with the same
// domain and path union their method maps; the same method with
// opposite decisions on the same domain+path is a configuration error.
export function mergeHttpPolicies(policies, errors = []) {
  const byKey = new Map();
  for (const p of policies) {
    const key = `${p.domain}\n${p.path}`;
    let merged = byKey.get(key);
    if (!merged) {
      merged = {
        resource: p.resource,
        domain: p.domain,
        path: p.path,
        methods: {},
        source: p.source ?? null,
        resources: [],
        sources: [],
      };
      byKey.set(key, merged);
    }
    if (!merged.resources.includes(p.resource)) merged.resources.push(p.resource);
    const src = p.source ?? null;
    if (src && !merged.sources.includes(src)) merged.sources.push(src);
    for (const [method, decision] of Object.entries(p.methods ?? {})) {
      const prev = merged.methods[method];
      if (prev !== undefined && prev !== decision) {
        errors.push(`conflicting HTTP method policies for ${method} on ${p.domain}${p.path}: "${prev}" vs "${decision}" (${src ?? "unknown source"}); align the annotations for this URL`);
        continue;
      }
      merged.methods[method] = decision;
    }
  }
  const out = [...byKey.values()];
  for (const p of out) {
    const sorted = {};
    for (const k of Object.keys(p.methods).sort()) sorted[k] = p.methods[k];
    p.methods = sorted;
  }
  out.sort((a, b) => a.domain.localeCompare(b.domain) || a.path.localeCompare(b.path) || a.resource.localeCompare(b.resource));
  return out;
}

export function describeHttpPolicy(policy) {
  return {
    resource: policy.resource,
    domain: policy.domain,
    path: policy.path,
    methods: { ...policy.methods },
    source: policy.source ?? null,
    ...(policy.resources?.length > 1 ? { resources: [...policy.resources] } : {}),
    ...(policy.sources?.length > 1 ? { sources: [...policy.sources] } : {}),
  };
}

// ---------------------------------------------------------------------------
// Request evaluation (why-http)

function splitPathSegments(path) {
  return String(path).split("/").slice(1);
}

export function httpPathMatches(pattern, path) {
  const pat = splitPathSegments(pattern);
  const actual = splitPathSegments(path);
  const go = (pi, ai) => {
    if (pi === pat.length) return ai === actual.length;
    const seg = pat[pi];
    if (seg === "**") return true; // validated as final segment: zero or more
    if (ai >= actual.length) return false;
    if (seg !== "*" && seg !== actual[ai]) return false;
    return go(pi + 1, ai + 1);
  };
  return go(0, 0);
}

export function httpDomainMatches(patternDomain, host) {
  const pattern = String(patternDomain).toLowerCase();
  const actual = String(host).toLowerCase().replace(/\.$/, "");
  if (pattern === actual) return true;
  const pLabels = pattern.split(".");
  const aLabels = actual.split(".");
  if (pLabels[0] === "*") {
    const suffix = pLabels.slice(1);
    return aLabels.length > suffix.length && suffix.every((l, idx) => aLabels[aLabels.length - suffix.length + idx] === l);
  }
  if (pLabels.length !== aLabels.length) return false;
  return pLabels.every((l, idx) => l === "*" || l === actual.split(".")[idx]);
}

export function parseHttpRequestUrl(url) {
  const raw = String(url ?? "");
  if (!raw.trim() || /\s/.test(raw)) {
    throw new HttpPolicyError(`invalid URL ${JSON.stringify(url)}: URL must be a non-empty string without whitespace`);
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch (e) {
    throw new HttpPolicyError(`invalid URL ${JSON.stringify(url)}: ${e.message}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new HttpPolicyError(`invalid URL ${JSON.stringify(url)}: only http and https URLs can be checked`);
  }
  return { domain: parsed.hostname.toLowerCase(), path: parsed.pathname || "/" };
}

// Evaluate one method+URL against annotated policies with nono's
// deny -> allow -> default order (no approve rules are generated).
// Returns {status: "allowed"|"denied"|"unguarded", method, url, domain,
// path, reasons, policies}.
export function evaluateHttp(policies, method, url) {
  const verdict = (status, reasons, extra = {}) => ({
    status,
    method: extra.method ?? String(method ?? ""),
    url: String(url ?? ""),
    domain: extra.domain ?? null,
    path: extra.path ?? null,
    reasons,
    policies: extra.policies ?? [],
  });

  let normalizedMethod;
  try {
    normalizedMethod = normalizeHttpMethod(method, "HTTP method");
  } catch (e) {
    return verdict("denied", [{ code: "invalid_http_method", message: e.message }]);
  }
  let parsed;
  try {
    parsed = parseHttpRequestUrl(url);
  } catch (e) {
    return verdict("denied", [{ code: "invalid_url", message: e.message }], { method: normalizedMethod });
  }
  const base = { method: normalizedMethod, domain: parsed.domain, path: parsed.path };
  const list = Array.isArray(policies) ? policies : [];
  const domainPolicies = list.filter((p) => p && typeof p.domain === "string" && httpDomainMatches(p.domain, parsed.domain));
  if (!domainPolicies.length) {
    return verdict("unguarded", [{
      code: "no_http_policy",
      message: `no annotated webfetch policy covers host ${parsed.domain}; OpenCode webfetch permissions and host network policy decide`,
    }], base);
  }
  const pathPolicies = domainPolicies.filter((p) => httpPathMatches(p.path, parsed.path));
  const denyMatches = pathPolicies.filter((p) => p.methods?.[normalizedMethod] === "deny");
  if (denyMatches.length) {
    const resources = denyMatches.map((p) => p.resource).join(", ");
    return verdict("denied", [{
      code: "http_method_denied",
      message: `${normalizedMethod} is denied for ${parsed.path} on ${parsed.domain} by the annotated policy for ${resources}`,
    }], { ...base, policies: denyMatches.map(describeHttpPolicy) });
  }
  const allowMatches = pathPolicies.filter((p) => p.methods?.[normalizedMethod] === "allow");
  if (allowMatches.length) {
    const resources = allowMatches.map((p) => p.resource).join(", ");
    return verdict("allowed", [{
      code: "http_method_allowed",
      message: `${normalizedMethod} is allowed for ${parsed.path} on ${parsed.domain} by the annotated policy for ${resources}`,
    }], { ...base, policies: allowMatches.map(describeHttpPolicy) });
  }
  if (pathPolicies.length) {
    const resources = pathPolicies.map((p) => p.resource).join(", ");
    return verdict("denied", [{
      code: "http_method_not_allowed",
      message: `${normalizedMethod} is not allowed for ${parsed.path} on ${parsed.domain}; unlisted methods default to deny under ${resources}`,
    }], { ...base, policies: pathPolicies.map(describeHttpPolicy) });
  }
  return verdict("denied", [{
    code: "http_path_not_allowed",
    message: `no annotated policy path matches ${parsed.path} on ${parsed.domain}; the endpoint policy for this domain defaults to deny`,
  }], { ...base, policies: domainPolicies.map(describeHttpPolicy) });
}

export function formatWhyHttp(verdict, opts = {}) {
  const label = `${verdict.method} ${verdict.url}`;
  if (opts.json) {
    return JSON.stringify({
      status: verdict.status === "denied" ? "denied" : "allowed",
      guarded: verdict.status !== "unguarded",
      method: verdict.method,
      url: verdict.url,
      domain: verdict.domain,
      path: verdict.path,
      reasons: verdict.reasons,
      policies: verdict.policies,
    }, null, 2);
  }
  const status = verdict.status === "denied" ? "DENIED" : verdict.status === "allowed" ? "ALLOWED" : "ALLOWED (unguarded)";
  const lines = [`${status}  ${label}`];
  const seen = new Set();
  for (const r of verdict.reasons ?? []) {
    const key = `${r.code}|${r.message}`;
    if (seen.has(key)) continue;
    seen.add(key);
    lines.push(`  [${r.code}] ${r.message}`);
  }
  for (const p of verdict.policies ?? []) {
    lines.push(`  policy: ${p.resource}${p.source ? `  (${p.source})` : ""}`);
  }
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// Merge compiled policies into a nono profile's network.allow_domain

function ruleKey(rule) {
  return `${rule.method} ${rule.path}`;
}

function normalizeProfileRuleMethod(method) {
  if (method === "*") return "*";
  return normalizeHttpMethod(method, "endpoint rule method");
}

function defaultDecisionOf(value) {
  if (typeof value === "string") return value;
  if (value && typeof value === "object") return value.decision ?? null;
  return null;
}

function endpointPolicyForDomain(domainPolicies) {
  const deny = new Map();
  const allow = new Map();
  for (const p of domainPolicies) {
    for (const [method, decision] of Object.entries(p.methods ?? {})) {
      const rule = { method, path: p.path };
      (decision === "deny" ? deny : allow).set(ruleKey(rule), rule);
    }
  }
  const byPathMethod = (a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method);
  const policy = {};
  if (deny.size) policy.deny = [...deny.values()].sort(byPathMethod);
  if (allow.size) policy.allow = [...allow.values()].sort(byPathMethod);
  policy.default = { decision: "deny" };
  return policy;
}

// Merge generated endpoint policies into profile.network.allow_domain
// (profile is mutated; callers pass a clone). Existing unrelated
// entries pass through. A plain-string entry for a generated domain is
// replaced by the restricted entry so the annotation cannot be bypassed
// through an unfiltered tunnel; an endpoints entry is converted into
// endpoint_policy allow rules; an endpoint_policy entry is unioned with
// the default tightened to deny when needed. Entries carrying both
// endpoints and endpoint_policy, and duplicate entries for one domain,
// are reported as errors and left untouched for that domain.
export function applyHttpPoliciesToProfile(profile, policies) {
  const notes = [];
  const errors = [];
  if (!policies?.length) return { notes, errors };
  if (!profile.network || typeof profile.network !== "object" || Array.isArray(profile.network)) {
    profile.network = {};
  }
  const network = profile.network;
  if (network.allow_domain === undefined) network.allow_domain = [];
  if (!Array.isArray(network.allow_domain)) {
    errors.push("profile network.allow_domain is not an array; HTTP method policies were not merged");
    return { notes, errors };
  }
  const allowDomain = network.allow_domain;

  const byDomain = new Map();
  for (const p of policies) {
    const list = byDomain.get(p.domain) ?? [];
    list.push(p);
    byDomain.set(p.domain, list);
  }

  const entryDomain = (entry) => {
    if (typeof entry === "string") return entry.toLowerCase();
    if (entry && typeof entry === "object" && typeof entry.domain === "string") return entry.domain.toLowerCase();
    return null;
  };

  for (const domain of [...byDomain.keys()].sort()) {
    const generated = endpointPolicyForDomain(byDomain.get(domain));
    const matches = [];
    allowDomain.forEach((entry, idx) => {
      if (entryDomain(entry) === domain) matches.push(idx);
    });
    if (matches.length > 1) {
      errors.push(`profile network.allow_domain has multiple entries for domain "${domain}"; merge them into one entry before exporting HTTP method policies`);
      continue;
    }
    if (!matches.length) {
      allowDomain.push({ domain, endpoint_policy: generated });
      continue;
    }
    const idx = matches[0];
    const entry = allowDomain[idx];
    if (typeof entry === "string") {
      allowDomain[idx] = { domain, endpoint_policy: generated };
      notes.push(`network.allow_domain ${domain}: base profile allowed the domain without endpoint restrictions; replaced with the restricted endpoint_policy entry`);
      continue;
    }
    const hasEndpoints = entry.endpoints !== undefined;
    const hasPolicy = entry.endpoint_policy !== undefined;
    if (hasEndpoints && hasPolicy) {
      errors.push(`profile network.allow_domain entry for "${domain}" sets both endpoints and endpoint_policy; keep one form in the base profile`);
      continue;
    }
    if (hasEndpoints) {
      if (!Array.isArray(entry.endpoints)) {
        errors.push(`profile network.allow_domain entry for "${domain}" has a non-array endpoints value`);
        continue;
      }
      const allow = new Map();
      let bad = false;
      for (const rule of entry.endpoints) {
        if (!rule || typeof rule !== "object" || typeof rule.method !== "string" || typeof rule.path !== "string") {
          errors.push(`profile network.allow_domain entry for "${domain}" has an endpoints rule without a method and path`);
          bad = true;
          break;
        }
        let method;
        try {
          method = normalizeProfileRuleMethod(rule.method);
        } catch (e) {
          errors.push(`profile network.allow_domain entry for "${domain}": ${e.message}`);
          bad = true;
          break;
        }
        const kept = { method, path: rule.path };
        allow.set(ruleKey(kept), kept);
      }
      if (bad) continue;
      for (const rule of generated.allow ?? []) allow.set(ruleKey(rule), rule);
      const merged = { domain };
      for (const [k, v] of Object.entries(entry)) {
        if (k !== "domain" && k !== "endpoints" && k !== "endpoint_policy") merged[k] = v;
      }
      merged.endpoint_policy = {};
      if (generated.deny?.length) merged.endpoint_policy.deny = generated.deny;
      if (allow.size) merged.endpoint_policy.allow = [...allow.values()];
      merged.endpoint_policy.default = { decision: "deny" };
      allowDomain[idx] = merged;
      notes.push(`network.allow_domain ${domain}: base endpoints rules converted to endpoint_policy allow rules and merged with the generated policy`);
      continue;
    }
    if (hasPolicy) {
      const base = entry.endpoint_policy;
      if (!base || typeof base !== "object" || Array.isArray(base)) {
        errors.push(`profile network.allow_domain entry for "${domain}" has a non-object endpoint_policy`);
        continue;
      }
      const merged = { ...base };
      const union = (existing, generatedRules, listName) => {
        if (!Array.isArray(existing) && existing !== undefined) {
          errors.push(`profile network.allow_domain entry for "${domain}" endpoint_policy.${listName} is not an array`);
          return null;
        }
        const map = new Map();
        for (const r of existing ?? []) {
          if (r && typeof r === "object" && typeof r.method === "string" && typeof r.path === "string") map.set(ruleKey(r), r);
        }
        for (const r of generatedRules ?? []) map.set(ruleKey(r), r);
        return [...map.values()];
      };
      const deny = union(base.deny, generated.deny, "deny");
      const allow = union(base.allow, generated.allow, "allow");
      if (deny === null || allow === null) continue;
      if (deny.length) merged.deny = deny; else delete merged.deny;
      if (allow.length) merged.allow = allow; else delete merged.allow;
      if (defaultDecisionOf(base.default) !== "deny") {
        merged.default = { decision: "deny" };
        notes.push(`network.allow_domain ${domain}: endpoint_policy default tightened to deny so unlisted methods stay denied`);
      }
      const denyKeys = new Set(deny.map(ruleKey));
      const overlap = allow.filter((r) => denyKeys.has(ruleKey(r)));
      for (const r of overlap) {
        notes.push(`network.allow_domain ${domain}: rule ${r.method} ${r.path} appears in both allow and deny; deny takes precedence`);
      }
      allowDomain[idx] = { ...entry, endpoint_policy: merged };
      continue;
    }
    // Entry with neither form: attach the generated policy.
    allowDomain[idx] = { ...entry, domain, endpoint_policy: generated };
    notes.push(`network.allow_domain ${domain}: base entry carried no endpoint restrictions; attached the generated endpoint_policy`);
  }
  return { notes, errors };
}
