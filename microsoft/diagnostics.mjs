// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-microsoft",
    name: "createMicrosoftGraphOAuthProvider",
  },
];
function inspect(input, { absent, unknown }) {
  function microsoft(r) {
    const tenant = r.get("$self");
    if (tenant === unknown) r.pending.add("tenant");
    else if (
      typeof tenant !== "string" ||
      !/^[\da-f]{8}-[\da-f]{4}-[1-5][\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/i.test(
        tenant,
      )
    )
      r.errors.add("Supply an exact Graph tenant UUID");
    else if (r.prod)
      r.warnings.add(
        "The pinned Graph descriptor lacks pushed authorization, rich authorization requests and resource indicators",
      );
  }
  microsoft(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-microsoft diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
