// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-http-destination",
    name: "createAgentExchangeHttpDestination",
  },
];
function inspect(input, { absent, unknown }) {
  function httpDestination(r) {
    for (const key of ["challengeField", "secretField", "reference"]) {
      const v = r.get(key);
      if (v === absent) continue;
      if (v === unknown) r.pending.add(key);
      else if (
        typeof v !== "string" ||
        !v.length ||
        (key === "reference"
          ? v.length > 512
          : !/^[A-Za-z][A-Za-z0-9_.-]{0,127}$/.test(v))
      )
        r.errors.add("Invalid " + key);
    }
  }
  httpDestination(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-http-destination diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
