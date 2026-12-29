// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-mandate-stores",
    name: "createRedisAgentExchangeMandateStore",
  },
];
function inspect(input, { absent, unknown }) {
  function mandateStore(r) {
    prefix(r);
    if (r.object("client")) r.callback("client.eval");
  }
  function prefix(r) {
    const v = r.get("keyPrefix");
    if (v === unknown) r.pending.add("keyPrefix");
    else if (
      v !== absent &&
      (typeof v !== "string" || !v.length || v.length > 256)
    )
      r.errors.add("Use a Redis prefix of 1 to 256 characters");
  }
  mandateStore(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-mandate-stores diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
