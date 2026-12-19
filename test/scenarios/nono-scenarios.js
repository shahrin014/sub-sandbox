// Readable, checkable scenarios for the permissions -> nono translation.
//
// Each scenario starts from *standard* OpenCode shell permissions (the
// `given.permissions` an operator would write in opencode.json(c)), states
// the exact nono invocation_policy the translation must produce
// (`expectedNono`), and pins the allow/deny outcome for a table of argv
// cases under TWO evaluators:
//   - `nono`:   nono's own invocation_policy semantics (deny rules first,
//               then approve, then allow, then default; argv matchers are
//               exact / prefix / contains literal sequences). Verified
//               against the real binary in
//               test/integration/nono-binary.test.js (`nono why`).
//   - `plugin`: sub-sandbox's stricter guard evaluation.
// Where the two disagree, the case note says why — those divergences are
// the documented export approximations, not accidents.
//
// Nothing in these tests ever executes the guarded command: the plugin
// side is a pure verdict function and the nono side is `nono why`.

export const SCENARIOS = [
  {
    id: "allow-value1-deny-value2",
    title: "Allow --parameter=value1, explicitly deny --parameter=value2",
    command: "mycommand",
    given: {
      permissions: [
        { action: "shell", resource: "mycommand * --parameter=value1", effect: "allow" },
        { action: "shell", resource: "mycommand * --parameter=value2", effect: "deny" },
      ],
    },
    expectedNono: {
      default: "deny",
      allow: [{ contains: ["--parameter=value1"] }],
      // The value2 deny guard, plus the synthesized deny of the split form
      // (--parameter value1) that the = form requirement implies.
      deny: [{ contains: ["--parameter=value2"] }, { contains: ["--parameter"] }],
    },
    cases: [
      { argv: ["--parameter=value1"], nono: "allow", plugin: "allow", note: "mandatory parameter present with mandatory value" },
      { argv: ["--parameter=value2"], nono: "deny", plugin: "deny", note: "explicit deny rule hits before allow/default" },
      { argv: [], nono: "deny", plugin: "deny", note: "no allow rule matches; default deny" },
      { argv: ["--other=x"], nono: "deny", plugin: "deny", note: "unrelated flag matches nothing; default deny" },
      { argv: ["--parameter=value1", "--parameter=value2"], nono: "deny", plugin: "deny", note: "both present: nono evaluates deny rules before allow rules; plugin denies the conflicting value" },
      { argv: ["--parameter", "value1"], nono: "deny", plugin: "deny", note: "split form blocked by the synthesized deny of bare --parameter (nono) and by wrong-form check (plugin)" },
      { argv: ["--parameter=value1", "extra"], nono: "allow", plugin: "deny", note: "DIVERGENCE (documented): nono contains matches anywhere in argv; the plugin additionally enforces the glob's token position" },
    ],
  },
  {
    id: "allow-value1-blanket-deny",
    title: "Allow --parameter=value1, blanket deny everything else (default deny)",
    command: "mycommand",
    given: {
      permissions: [
        { action: "shell", resource: "mycommand * --parameter=value1", effect: "allow" },
      ],
    },
    expectedNono: {
      default: "deny",
      allow: [{ contains: ["--parameter=value1"] }],
      deny: [{ contains: ["--parameter"] }],
    },
    cases: [
      { argv: ["--parameter=value1"], nono: "allow", plugin: "allow", note: "allow rule matches, default deny never reached" },
      { argv: ["--parameter=value2"], nono: "deny", plugin: "deny", note: "no deny rule needed: default deny rejects everything not allowed" },
      { argv: [], nono: "deny", plugin: "deny", note: "bare command denied by default" },
      { argv: ["--parameter=value1", "--parameter=value2"], nono: "allow", plugin: "deny", note: "DIVERGENCE (documented): nono sees the mandatory token and allows — it cannot express 'no conflicting second value'. The plugin denies. Use the previous scenario's explicit deny when running under nono alone" },
      { argv: ["--parameter=value1", "extra"], nono: "allow", plugin: "deny", note: "DIVERGENCE (documented): contains matches anywhere; plugin enforces position" },
      { argv: ["--parameter", "value1"], nono: "deny", plugin: "deny", note: "split form denied by synthesized bare-flag deny rule" },
    ],
  },
  {
    id: "deny-value1-blanket-allow",
    title: "Deny --parameter=value1, blanket allow everything else (default allow)",
    command: "mycommand",
    given: {
      permissions: [
        { action: "shell", resource: "*", effect: "allow" },
        { action: "shell", resource: "mycommand * --parameter=value1", effect: "deny" },
      ],
    },
    expectedNono: {
      default: "allow",
      allow: [],
      deny: [{ contains: ["--parameter=value1"] }],
    },
    cases: [
      { argv: ["--parameter=value1"], nono: "deny", plugin: "deny", note: "deny rule beats the allow default" },
      { argv: ["--parameter=value2"], nono: "allow", plugin: "allow", note: "no rule matches; default allow (plugin: unguarded pass-through)" },
      { argv: [], nono: "allow", plugin: "allow", note: "bare command allowed by default" },
      { argv: ["--parameter=value1", "--parameter=value2"], nono: "deny", plugin: "allow", note: "DIVERGENCE (documented): nono contains matches anywhere in argv; the plugin deny guard follows glob position (value1 is not final here), so it does not fire" },
      { argv: ["extra", "--parameter=value1"], nono: "deny", plugin: "deny", note: "mandatory-value token present (last, per glob position)" },
      { argv: ["--parameter=value1", "extra"], nono: "deny", plugin: "allow", note: "DIVERGENCE (documented): nono contains matches anywhere; the plugin deny guard follows glob position, so a non-final value1 is not matched there. The nono profile is the stricter artifact for this shape" },
    ],
  },
];
