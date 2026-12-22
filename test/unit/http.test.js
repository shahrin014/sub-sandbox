import { test } from "node:test";
import assert from "node:assert/strict";
import {
  applyHttpPoliciesToProfile,
  compileHttpResource,
  evaluateHttp,
  formatWhyHttp,
  HttpPolicyError,
  isMethodAnnotation,
  mergeHttpPolicies,
  normalizeHttpMethod,
  parseMethodAnnotation,
} from "../../src/http.js";

test("annotation recognition requires the method map form", () => {
  assert.equal(isMethodAnnotation(' method: { GET: "allow" } '), true);
  assert.equal(isMethodAnnotation('method:{GET:"allow"}'), true);
  assert.equal(isMethodAnnotation('method { GET: "allow" }'), true);
  assert.equal(isMethodAnnotation(" method: see the docs "), false);
  assert.equal(isMethodAnnotation("methods: a lot"), false);
  assert.equal(isMethodAnnotation("an ordinary comment"), false);
});

test("parseMethodAnnotation normalizes methods and sorts keys", () => {
  assert.deepEqual(
    parseMethodAnnotation(' method: { post: "deny", GET: "allow", Delete: \'deny\' } '),
    { DELETE: "deny", GET: "allow", POST: "deny" },
  );
  assert.deepEqual(parseMethodAnnotation('method: { "PATCH": "allow", }'), { PATCH: "allow" });
});

test("parseMethodAnnotation rejects malformed maps with actionable errors", () => {
  const bad = [
    'method { GET: "allow" }',
    'method: GET: "allow"',
    'method: { GET: "maybe" }',
    "method: { GET: allow }",
    'method: { GET "allow" }',
    'method: { GET: "allow", get: "deny" }',
    'method: { *: "allow" }',
    'method: { "": "allow" }',
    "method: { }",
    'method: { GET: "allow" } trailing',
    'method: { GET: "allow"',
    'method: { GE T: "allow" }',
  ];
  for (const text of bad) {
    assert.throws(() => parseMethodAnnotation(text, "cfg"), HttpPolicyError, text);
  }
  assert.throws(() => parseMethodAnnotation('method: { GET: "maybe" }', "cfg"), /cfg/);
});

test("normalizeHttpMethod uppercases concrete tokens only", () => {
  assert.equal(normalizeHttpMethod("get"), "GET");
  assert.equal(normalizeHttpMethod(" mkcol "), "MKCOL");
  assert.throws(() => normalizeHttpMethod("*"), /wildcard/);
  assert.throws(() => normalizeHttpMethod(""), /not a valid/);
  assert.throws(() => normalizeHttpMethod("GE T"), /not a valid/);
  assert.throws(() => normalizeHttpMethod(null), /not a valid/);
});

test("compileHttpResource decomposes URL patterns into domain and path", () => {
  assert.deepEqual(compileHttpResource("https://api.example.com/v1/**"), { domain: "api.example.com", path: "/v1/**" });
  assert.deepEqual(compileHttpResource("https://API.Example.COM./v1/items"), { domain: "api.example.com", path: "/v1/items" });
  assert.deepEqual(compileHttpResource("https://api.example.com"), { domain: "api.example.com", path: "/" });
  assert.deepEqual(compileHttpResource("http://localhost/v1/*"), { domain: "localhost", path: "/v1/*" });
  assert.deepEqual(compileHttpResource("https://*.example.com/v1/**"), { domain: "*.example.com", path: "/v1/**" });
  assert.deepEqual(compileHttpResource("https://jenkins.*.ci.example.com/a"), { domain: "jenkins.*.ci.example.com", path: "/a" });
  assert.deepEqual(compileHttpResource("https://192.168.0.1/a/"), { domain: "192.168.0.1", path: "/a/" });
});

test("compileHttpResource rejects unsupported or broadening forms", () => {
  const bad = [
    "*",
    "api.example.com/v1/**",
    "ftp://api.example.com/v1/**",
    "https://user:pass@api.example.com/v1/**",
    "https://api.example.com:8443/v1/**",
    "https://[::1]/v1/**",
    "https://*/v1/**",
    "https://*.com/v1/**",
    "https://*.*.example.com/v1/**",
    "https://foo*.example.com/v1/**",
    "https://exa_mple.com/v1/**",
    "https://api..example.com/v1/**",
    "https://api.example.com/v1/foo*",
    "https://api.example.com/v1/**/items",
    "https://api.example.com/v1/items?x=1",
    "https://api.example.com/v1/items#frag",
    "https://api.example.com/v1//items",
    "https://api.example.com/v1/../items",
    "https://api.example.com/v1/it?ms",
    "https://api.example.com/v1/it ems",
  ];
  for (const resource of bad) {
    assert.throws(() => compileHttpResource(resource, "cfg"), HttpPolicyError, resource);
  }
  assert.throws(() => compileHttpResource("*"), /not an http\(s\) URL/);
  assert.throws(() => compileHttpResource("https://api.example.com:8443/v1/**"), /port/);
  assert.throws(() => compileHttpResource("https://*/**"), /too broad/);
});

function policy(resource, methods, source = "cfg") {
  const { domain, path } = compileHttpResource(resource);
  return { resource, domain, path, methods, source };
}

test("mergeHttpPolicies unions disjoint methods and reports conflicts", () => {
  const errors = [];
  const merged = mergeHttpPolicies([
    policy("https://api.example.com/v1/**", { GET: "allow" }),
    policy("https://api.example.com/v1/**", { POST: "deny" }),
    policy("https://api.example.com/v1/**", { GET: "allow" }),
  ], errors);
  assert.equal(errors.length, 0);
  assert.equal(merged.length, 1);
  assert.deepEqual(merged[0].methods, { GET: "allow", POST: "deny" });

  const conflictErrors = [];
  const conflicted = mergeHttpPolicies([
    policy("https://api.example.com/v1/**", { GET: "allow" }, "a.jsonc"),
    policy("https://api.example.com/v1/**", { GET: "deny" }, "b.jsonc"),
  ], conflictErrors);
  assert.ok(conflictErrors.some((e) => e.includes("conflicting HTTP method policies") && e.includes("GET")));
  assert.equal(conflicted[0].methods.GET, "allow", "first decision kept deterministically");
});

test("evaluateHttp applies allow, explicit deny, and default deny", () => {
  const policies = [policy("https://api.example.com/v1/**", { GET: "allow", POST: "deny" })];
  assert.equal(evaluateHttp(policies, "GET", "https://api.example.com/v1/items").status, "allowed");
  const denied = evaluateHttp(policies, "post", "https://api.example.com/v1/items");
  assert.equal(denied.status, "denied");
  assert.equal(denied.reasons[0].code, "http_method_denied");
  const unlisted = evaluateHttp(policies, "DELETE", "https://api.example.com/v1/items");
  assert.equal(unlisted.status, "denied");
  assert.equal(unlisted.reasons[0].code, "http_method_not_allowed");
  const rootMiss = evaluateHttp(policies, "GET", "https://api.example.com/v1");
  assert.equal(rootMiss.status, "allowed", "endpoint ** matches zero or more segments, so /v1/** covers /v1");
  const otherPath = evaluateHttp(policies, "GET", "https://api.example.com/other");
  assert.equal(otherPath.status, "denied");
  assert.equal(otherPath.reasons[0].code, "http_path_not_allowed");
  const otherHost = evaluateHttp(policies, "GET", "https://other.example.com/v1/items");
  assert.equal(otherHost.status, "unguarded");
  assert.equal(otherHost.reasons[0].code, "no_http_policy");
});

test("evaluateHttp gives deny precedence across overlapping paths", () => {
  const policies = [
    policy("https://api.example.com/v1/**", { GET: "allow" }),
    policy("https://api.example.com/v1/items", { GET: "deny" }),
  ];
  assert.equal(evaluateHttp(policies, "GET", "https://api.example.com/v1/items").status, "denied");
  assert.equal(evaluateHttp(policies, "GET", "https://api.example.com/v1/other").status, "allowed");
});

test("evaluateHttp matches single-segment and wildcard domains", () => {
  const policies = [
    policy("https://*.example.com/v1/*", { GET: "allow" }),
    policy("https://jenkins.*.ci.example.com/a", { GET: "allow" }),
  ];
  assert.equal(evaluateHttp(policies, "GET", "https://a.b.example.com/v1/x").status, "allowed");
  assert.equal(evaluateHttp(policies, "GET", "https://example.com/v1/x").status, "unguarded");
  assert.equal(evaluateHttp(policies, "GET", "https://a.example.com/v1/x/y").status, "denied");
  assert.equal(evaluateHttp(policies, "GET", "https://jenkins.prod.ci.example.com/a").status, "allowed");
  // jenkins.ci.example.com also matches the *.example.com domain entry,
  // whose paths do not include /a, so the domain default denies it.
  assert.equal(evaluateHttp(policies, "GET", "https://jenkins.ci.example.com/a").status, "denied");
  assert.equal(evaluateHttp(policies, "GET", "https://jenkins.a.b.ci.example.com/a").status, "denied");
});

test("evaluateHttp returns denied verdicts for invalid method and URL input", () => {
  const policies = [policy("https://api.example.com/v1/**", { GET: "allow" })];
  assert.equal(evaluateHttp(policies, "*", "https://api.example.com/v1/x").reasons[0].code, "invalid_http_method");
  assert.equal(evaluateHttp(policies, "GET", "not a url").reasons[0].code, "invalid_url");
  assert.equal(evaluateHttp(policies, "GET", "ftp://api.example.com/v1/x").reasons[0].code, "invalid_url");
  assert.equal(evaluateHttp(null, "GET", "https://api.example.com/v1/x").status, "unguarded");
});

test("formatWhyHttp renders text and JSON verdicts", () => {
  const policies = [policy("https://api.example.com/v1/**", { GET: "allow" }, "opencode.jsonc")];
  const allowed = evaluateHttp(policies, "GET", "https://api.example.com/v1/items");
  assert.match(formatWhyHttp(allowed), /^ALLOWED  GET /);
  assert.match(formatWhyHttp(allowed), /policy: https:\/\/api\.example\.com\/v1\/\*\*  \(opencode\.jsonc\)/);
  const json = JSON.parse(formatWhyHttp(allowed, { json: true }));
  assert.equal(json.status, "allowed");
  assert.equal(json.guarded, true);
  assert.equal(json.domain, "api.example.com");
  const denied = evaluateHttp(policies, "POST", "https://api.example.com/v1/items");
  assert.match(formatWhyHttp(denied), /^DENIED/);
  assert.equal(JSON.parse(formatWhyHttp(denied, { json: true })).status, "denied");
  const unguarded = evaluateHttp(policies, "GET", "https://x.example.com/");
  assert.match(formatWhyHttp(unguarded), /^ALLOWED \(unguarded\)/);
  assert.equal(JSON.parse(formatWhyHttp(unguarded, { json: true })).guarded, false);
});

test("applyHttpPoliciesToProfile emits the endpoint_policy shape from the plan", () => {
  const profile = {};
  const { notes, errors } = applyHttpPoliciesToProfile(profile, [
    policy("https://api.example.com/v1/**", { GET: "allow", POST: "deny" }),
  ]);
  assert.deepEqual(errors, []);
  assert.deepEqual(notes, []);
  assert.deepEqual(profile.network.allow_domain, [{
    domain: "api.example.com",
    endpoint_policy: {
      deny: [{ method: "POST", path: "/v1/**" }],
      allow: [{ method: "GET", path: "/v1/**" }],
      default: { decision: "deny" },
    },
  }]);
});

test("applyHttpPoliciesToProfile merges same-domain paths into one entry", () => {
  const profile = {};
  applyHttpPoliciesToProfile(profile, [
    policy("https://api.example.com/v1/**", { GET: "allow" }),
    policy("https://api.example.com/v2/*", { PUT: "allow", DELETE: "deny" }),
  ]);
  assert.equal(profile.network.allow_domain.length, 1);
  assert.deepEqual(profile.network.allow_domain[0].endpoint_policy, {
    deny: [{ method: "DELETE", path: "/v2/*" }],
    allow: [
      { method: "GET", path: "/v1/**" },
      { method: "PUT", path: "/v2/*" },
    ],
    default: { decision: "deny" },
  });
});

test("applyHttpPoliciesToProfile replaces a plain domain entry with the restricted entry", () => {
  const profile = { network: { allow_domain: ["other.example.com", "api.example.com"] } };
  const { notes, errors } = applyHttpPoliciesToProfile(profile, [
    policy("https://api.example.com/v1/**", { GET: "allow" }),
  ]);
  assert.deepEqual(errors, []);
  assert.ok(notes.some((n) => n.includes("without endpoint restrictions")));
  assert.equal(profile.network.allow_domain[0], "other.example.com");
  assert.equal(profile.network.allow_domain[1].endpoint_policy.default.decision, "deny");
});

test("applyHttpPoliciesToProfile converts endpoints entries and preserves other keys", () => {
  const profile = {
    network: {
      allow_domain: [{
        domain: "api.example.com",
        endpoints: [{ method: "GET", path: "/health" }],
      }],
    },
  };
  const { notes, errors } = applyHttpPoliciesToProfile(profile, [
    policy("https://api.example.com/v1/**", { POST: "deny" }),
  ]);
  assert.deepEqual(errors, []);
  assert.ok(notes.some((n) => n.includes("converted to endpoint_policy")));
  const entry = profile.network.allow_domain[0];
  assert.equal("endpoints" in entry, false);
  assert.deepEqual(entry.endpoint_policy.allow, [{ method: "GET", path: "/health" }]);
  assert.deepEqual(entry.endpoint_policy.deny, [{ method: "POST", path: "/v1/**" }]);
  assert.deepEqual(entry.endpoint_policy.default, { decision: "deny" });
});

test("applyHttpPoliciesToProfile unions endpoint_policy entries and tightens the default", () => {
  const profile = {
    network: {
      allow_domain: [{
        domain: "api.example.com",
        endpoint_policy: {
          default: "allow",
          allow: [{ method: "GET", path: "/health" }],
          approve: [{ method: "POST", path: "/v1/jobs" }],
        },
      }],
    },
  };
  const { notes, errors } = applyHttpPoliciesToProfile(profile, [
    policy("https://api.example.com/v1/**", { GET: "allow", GET2: "deny" }),
    policy("https://api.example.com/health", { GET: "deny" }),
  ]);
  assert.deepEqual(errors, []);
  assert.ok(notes.some((n) => n.includes("default tightened to deny")));
  assert.ok(notes.some((n) => n.includes("GET /health") && n.includes("deny takes precedence")));
  const policyOut = profile.network.allow_domain[0].endpoint_policy;
  assert.deepEqual(policyOut.default, { decision: "deny" });
  assert.deepEqual(policyOut.approve, [{ method: "POST", path: "/v1/jobs" }]);
  assert.ok(policyOut.allow.some((r) => r.method === "GET" && r.path === "/health"));
  assert.ok(policyOut.deny.some((r) => r.method === "GET" && r.path === "/health"));
});

test("applyHttpPoliciesToProfile reports conflicting entry forms as errors", () => {
  const both = {
    network: {
      allow_domain: [{
        domain: "api.example.com",
        endpoints: [{ method: "GET", path: "/a" }],
        endpoint_policy: { allow: [{ method: "GET", path: "/b" }] },
      }],
    },
  };
  const { errors } = applyHttpPoliciesToProfile(both, [policy("https://api.example.com/v1/**", { GET: "allow" })]);
  assert.ok(errors.some((e) => e.includes("both endpoints and endpoint_policy")));
  assert.ok(both.network.allow_domain[0].endpoints, "conflicting entry left untouched");

  const dup = { network: { allow_domain: ["api.example.com", "api.example.com"] } };
  const dupResult = applyHttpPoliciesToProfile(dup, [policy("https://api.example.com/v1/**", { GET: "allow" })]);
  assert.ok(dupResult.errors.some((e) => e.includes("multiple entries")));

  const notArray = { network: { allow_domain: "api.example.com" } };
  const badResult = applyHttpPoliciesToProfile(notArray, [policy("https://api.example.com/v1/**", { GET: "allow" })]);
  assert.ok(badResult.errors.some((e) => e.includes("not an array")));
});

test("applyHttpPoliciesToProfile attaches a policy to a restriction-free object entry", () => {
  const profile = { network: { allow_domain: [{ domain: "api.example.com" }] } };
  const { notes, errors } = applyHttpPoliciesToProfile(profile, [
    policy("https://api.example.com/v1/**", { GET: "allow" }),
  ]);
  assert.deepEqual(errors, []);
  assert.ok(notes.some((n) => n.includes("no endpoint restrictions")));
  assert.equal(profile.network.allow_domain[0].endpoint_policy.default.decision, "deny");
});

test("applyHttpPoliciesToProfile reports malformed base rules", () => {
  const profile = {
    network: { allow_domain: [{ domain: "api.example.com", endpoints: [{ path: "/a" }] }] },
  };
  const { errors } = applyHttpPoliciesToProfile(profile, [policy("https://api.example.com/v1/**", { GET: "allow" })]);
  assert.ok(errors.some((e) => e.includes("without a method and path")));
});

test("compileHttpResource rejects backslash paths, bare wildcards, query-only resources, and empty resources", () => {
  assert.throws(() => compileHttpResource("https://api.example.com/v1\\items"), /backslashes/);
  assert.throws(() => compileHttpResource("https://x.*/a"), /too broad/);
  assert.throws(() => compileHttpResource("https://api.example.com?x=1"), /query or fragment/);
  assert.throws(() => compileHttpResource(""), /must be an http\(s\) URL string/);
  assert.throws(() => compileHttpResource(null), /must be an http\(s\) URL string/);
  assert.throws(() => compileHttpResource(42), /must be an http\(s\) URL string/);
});

test("evaluateHttp reports URL constructor failures as invalid_url", () => {
  const policies = [policy("https://api.example.com/v1/**", { GET: "allow" })];
  const verdict = evaluateHttp(policies, "GET", "://no-scheme");
  assert.equal(verdict.status, "denied");
  assert.equal(verdict.reasons[0].code, "invalid_url");
});

test("applyHttpPoliciesToProfile reports malformed endpoints and endpoint_policy shapes", () => {
  const gen = [policy("https://api.example.com/v1/**", { GET: "allow" })];

  const endpointsNotArray = { network: { allow_domain: [{ domain: "api.example.com", endpoints: "GET /a" }] } };
  const r1 = applyHttpPoliciesToProfile(endpointsNotArray, gen);
  assert.ok(r1.errors.some((e) => e.includes("non-array endpoints")));

  const badMethod = { network: { allow_domain: [{ domain: "api.example.com", endpoints: [{ method: "bad method", path: "/a" }] }] } };
  const r2 = applyHttpPoliciesToProfile(badMethod, gen);
  assert.ok(r2.errors.some((e) => e.includes("not a valid HTTP method token")), JSON.stringify(r2.errors));

  const policyNotObject = { network: { allow_domain: [{ domain: "api.example.com", endpoint_policy: "deny" }] } };
  const r3 = applyHttpPoliciesToProfile(policyNotObject, gen);
  assert.ok(r3.errors.some((e) => e.includes("non-object endpoint_policy")));

  const denyNotArray = {
    network: { allow_domain: [{ domain: "api.example.com", endpoint_policy: { deny: "POST /a", default: "deny" } }] },
  };
  const r4 = applyHttpPoliciesToProfile(denyNotArray, gen);
  assert.ok(r4.errors.some((e) => e.includes("endpoint_policy.deny is not an array")));
});

test("applyHttpPoliciesToProfile tightens a non-string non-object default and ignores domain-less entries", () => {
  const profile = {
    network: {
      allow_domain: [
        42,
        { domain: "api.example.com", endpoint_policy: { default: 42, allow: [{ method: "GET", path: "/health" }] } },
      ],
    },
  };
  const { notes, errors } = applyHttpPoliciesToProfile(profile, [
    policy("https://api.example.com/v1/**", { GET: "allow" }),
  ]);
  assert.deepEqual(errors, []);
  assert.ok(notes.some((n) => n.includes("default tightened to deny")));
  assert.equal(profile.network.allow_domain[0], 42, "domain-less entry preserved untouched");
  assert.deepEqual(profile.network.allow_domain[1].endpoint_policy.default, { decision: "deny" });
});
