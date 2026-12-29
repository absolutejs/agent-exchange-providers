// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-oauth",
    name: "createHardenedOAuthAuthorizationClient",
    methods: ["begin"],
  },
];
function inspect(input, { absent, unknown }) {
  function oauth(r, c) {
    if (!c.method) {
      r.callback("now", true);
      return;
    }
    oneOf(r, "assurance.approval", "webauthn-verifier-bound");
    oneOf(r, "assurance.credential", "sender-constrained");
    oneOf(r, "assurance.execution", "purpose-bound");
    const resource = c.receiverLiteral?.("profile.resource");
    if (typeof resource === "string")
      same(r, "resource.origin", URL.parse(resource)?.origin ?? absent);
    else r.pending.add("profile resource");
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
  oauth(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-oauth diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
