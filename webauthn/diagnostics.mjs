// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-webauthn",
    name: "createWebAuthnAgentExchangeApprovalProvider",
    methods: ["begin"],
  },
];
function inspect(input, { absent, unknown }) {
  function webauthn(r, c) {
    if (!c.method) {
      r.callback("now", true);
      return;
    }
    same(r, "subject", r.get("request.requester.subject"));
    same(r, "verifierOrigin", r.get("request.requester.authority"));
    const origin = c.receiverLiteral?.("origin");
    if (typeof origin === "string")
      same(r, "verifierOrigin", URL.parse(origin)?.origin ?? absent);
    r.text("challenge");
  }
  function same(r, key, other) {
    const value = r.get(key);
    if (value === unknown || other === unknown) r.pending.add(key);
    else if (typeof value !== "string" || !value || value !== other)
      r.errors.add("Mismatched " + key);
  }
  webauthn(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-webauthn diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
