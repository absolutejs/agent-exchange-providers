// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-browser",
    name: "createBrowserVerificationDestination",
  },
];
function inspect(input, { absent, unknown }) {
  function browser(r) {
    r.callback("now", true);
    confined(r);
    oneOf(r, "request.secretKind", "email-one-time-code");
    r.text("request.resource.challengeId");
    for (const key of ["origin", "operation"])
      same(r, "request.resource." + key, r.get("profile." + key));
  }
  function confined(r) {
    oneOf(r, "request.maximumUses", 1);
    oneOf(r, "request.processingMode", "tool-confined");
    oneOf(
      r,
      "request.assurance.approval",
      "standing-mandate",
      "webauthn-verifier-bound",
    );
    oneOf(r, "request.assurance.execution", "purpose-bound");
    oneOf(r, "request.assurance.credential", "token-confined-broker");
  }
  function oneOf(r, key, ...choices) {
    const value = r.get(key);
    if (value === unknown) r.pending.add(key);
    else if (!choices.includes(value))
      r.errors.add("Unsupported or missing " + key);
  }
  function same(r, key, other) {
    const value = r.get(key);
    if (value === unknown || other === unknown) r.pending.add(key);
    else if (typeof value !== "string" || !value || value !== other)
      r.errors.add("Mismatched " + key);
  }
  browser(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-browser diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
