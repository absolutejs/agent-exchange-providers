// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-secure-messaging-stores",
    name: "createRedisAgentExchangeReceiptStore",
  },
];
function inspect(input, { absent, unknown }) {
  function receiptStore(r) {
    prefix(r);
    identifier(r, "tenantId", r.get("tenantId"));
    if (r.object("codec")) {
      r.callback("codec.seal");
      r.callback("codec.open");
    }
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
  function identifier(r, key, value, max = 512) {
    if (value === unknown) r.pending.add(key);
    else if (
      typeof value !== "string" ||
      !value.trim() ||
      Buffer.byteLength(value) > max
    )
      r.errors.add("Invalid " + key);
  }
  receiptStore(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-secure-messaging-stores diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
