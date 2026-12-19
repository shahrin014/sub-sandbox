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

// Compound-command permutations over two commands. Each case spells out
// its subcommands explicitly ([command, argvAfterCommand] pairs) so the
// table can be checked by eye. `nono` = overall verdict when every
// subcommand is checked with `nono why` (deny if ANY subcommand denies;
// an unlisted command denies while mediation is active — see
// helpers.nonoVerdictFor). `plugin` = sub-sandbox why verdict for the
// whole compound line.
export const PERMUTATION_SCENARIOS = [
  {
    id: "compound-both-guarded",
    title: "mycommand1 + mycommand2, each with its own mandatory parameter",
    given: {
      permissions: [
        { action: "shell", resource: "mycommand1 * --parameter1=value1", effect: "allow" },
        { action: "shell", resource: "mycommand2 * --parameter2=value2", effect: "allow" },
      ],
    },
    expectedNonoByCommand: {
      mycommand1: {
        default: "deny",
        allow: [{ contains: ["--parameter1=value1"] }],
        deny: [{ contains: ["--parameter1"] }],
      },
      mycommand2: {
        default: "deny",
        allow: [{ contains: ["--parameter2=value2"] }],
        deny: [{ contains: ["--parameter2"] }],
      },
    },
    cases: [
      { line: "mycommand1 --parameter1=value1 && mycommand2 --parameter2=value2", subs: [["mycommand1", ["--parameter1=value1"]], ["mycommand2", ["--parameter2=value2"]]], nono: "allow", plugin: "allow", note: "both subcommands carry their own mandatory parameter" },
      { line: "mycommand1 && mycommand2 --parameter2=value2", subs: [["mycommand1", []], ["mycommand2", ["--parameter2=value2"]]], nono: "deny", plugin: "deny", note: "first subcommand missing its mandatory parameter" },
      { line: "mycommand1 --parameter1=value1 && mycommand2", subs: [["mycommand1", ["--parameter1=value1"]], ["mycommand2", []]], nono: "deny", plugin: "deny", note: "second subcommand missing its mandatory parameter" },
      { line: "mycommand1 && mycommand2 --parameter1=value1", subs: [["mycommand1", []], ["mycommand2", ["--parameter1=value1"]]], nono: "deny", plugin: "deny", note: "original shape: parameter1 appears only in the second subcommand; satisfies neither guard (mycommand2 needs parameter2)" },
      { line: "mycommand1 --parameter1=value1 && mycommand2 --parameter1=value1", subs: [["mycommand1", ["--parameter1=value1"]], ["mycommand2", ["--parameter1=value1"]]], nono: "deny", plugin: "deny", note: "mycommand2 given the wrong parameter" },
      { line: "mycommand1 --parameter1=evil && mycommand2 --parameter2=value2", subs: [["mycommand1", ["--parameter1=evil"]], ["mycommand2", ["--parameter2=value2"]]], nono: "deny", plugin: "deny", note: "wrong value in first subcommand" },
      { line: "mycommand1 --parameter1=value1 ; mycommand2 --parameter2=value2", subs: [["mycommand1", ["--parameter1=value1"]], ["mycommand2", ["--parameter2=value2"]]], nono: "allow", plugin: "allow", note: "semicolon sequence, both compliant" },
      { line: "mycommand1 --parameter1=value1 | mycommand2 --parameter2=value2", subs: [["mycommand1", ["--parameter1=value1"]], ["mycommand2", ["--parameter2=value2"]]], nono: "allow", plugin: "allow", note: "pipe, both compliant" },
      { line: "mycommand1 | mycommand2 --parameter2=value2", subs: [["mycommand1", []], ["mycommand2", ["--parameter2=value2"]]], nono: "deny", plugin: "deny", note: "pipe feeding from a non-compliant first subcommand" },
      { line: "mycommand1 --parameter1=value1 || mycommand2", subs: [["mycommand1", ["--parameter1=value1"]], ["mycommand2", []]], nono: "deny", plugin: "deny", note: "|| fallback subcommand evaluated on its own argv: missing parameter2" },
      { line: "mycommand2 --parameter2=value2 && mycommand1 --parameter1=value1", subs: [["mycommand2", ["--parameter2=value2"]], ["mycommand1", ["--parameter1=value1"]]], nono: "allow", plugin: "allow", note: "reversed order, both compliant" },
      { line: "mycommand1 --parameter1=value1 extra && mycommand2 --parameter2=value2", subs: [["mycommand1", ["--parameter1=value1", "extra"]], ["mycommand2", ["--parameter2=value2"]]], nono: "allow", plugin: "deny", note: "DIVERGENCE (documented): nono contains matches anywhere; plugin enforces glob position (parameter must be final)" },
      { line: "mycommand1 --parameter1=value2 && mycommand2 --parameter2=value1", subs: [["mycommand1", ["--parameter1=value2"]], ["mycommand2", ["--parameter2=value1"]]], nono: "deny", plugin: "deny", note: "values swapped between the two commands" },
      { line: "mycommand1 --parameter1=value1 && mycommand2 --parameter2=value2 && mycommand1", subs: [["mycommand1", ["--parameter1=value1"]], ["mycommand2", ["--parameter2=value2"]], ["mycommand1", []]], nono: "deny", plugin: "deny", note: "third subcommand revisits mycommand1 without its parameter" },
    ],
  },
  {
    id: "compound-one-guarded",
    title: "Only mycommand1 guarded; mycommand2 unguarded",
    given: {
      permissions: [
        { action: "shell", resource: "mycommand1 * --parameter1=value1", effect: "allow" },
      ],
    },
    expectedNonoByCommand: {
      mycommand1: {
        default: "deny",
        allow: [{ contains: ["--parameter1=value1"] }],
        deny: [{ contains: ["--parameter1"] }],
      },
    },
    cases: [
      { line: "mycommand1 && mycommand2 --parameter1=value1", subs: [["mycommand1", []], ["mycommand2", ["--parameter1=value1"]]], nono: "deny", plugin: "deny", note: "mycommand1 missing its parameter (mycommand2 also unlisted: why-query denied, runtime unmediated — either way the line is denied)" },
      { line: "mycommand1 --parameter1=value1 && mycommand2 --anything", subs: [["mycommand1", ["--parameter1=value1"]], ["mycommand2", ["--anything"]]], nono: "deny", plugin: "allow", note: "why-query divergence only: nono why answers denied/command_not_policy_controlled for unlisted mycommand2 (no mediated edge), but at runtime nono runs unlisted commands unmediated under the session sandbox — the same pass-through the plugin applies. Runtime-aligned; why-framing differs" },
      { line: "mycommand2 --parameter1=value1 && mycommand1 --parameter1=value1", subs: [["mycommand2", ["--parameter1=value1"]], ["mycommand1", ["--parameter1=value1"]]], nono: "deny", plugin: "allow", note: "why-query divergence only (same unlisted-command framing), order reversed; runtime-aligned" },
      { line: "mycommand2 --parameter1=value1 && mycommand1", subs: [["mycommand2", ["--parameter1=value1"]], ["mycommand1", []]], nono: "deny", plugin: "deny", note: "guarded subcommand last and missing its parameter" },
    ],
  },
];
