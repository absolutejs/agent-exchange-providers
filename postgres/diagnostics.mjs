// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-postgres",
    name: "createPostgresAgentExchangeStores",
  },
];
function inspect(input, { absent, unknown }) {
  function postgres(r) {
    r.callback("now", true);
    const tenant = r.get("tenantId");
    r.text("tenantId");
    if (typeof tenant === "string" && tenant.length > 512)
      r.errors.add("Limit tenantId to 512 characters");
  }
  postgres(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-postgres diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
