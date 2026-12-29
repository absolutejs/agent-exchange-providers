// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-provider-conformance",
    name: "evaluateOAuthProviderConformance",
  },
];
function inspect(input, { absent, unknown }) {
  function conformance(r) {
    r.text("provider");
    const id = r.get("provider");
    if (typeof id === "string" && id.length > 128)
      r.errors.add("Limit the provider identifier to 128 characters");
  }
  conformance(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-provider-conformance diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
