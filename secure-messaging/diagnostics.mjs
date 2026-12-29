// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-secure-messaging",
    name: "createAgentExchangeSecureMessagingTransport",
  },
];
function inspect(input, { absent, unknown }) {
  function messaging(r) {
    r.limit("sendTimeoutMs");
    r.callback("sleep", true);
    r.callback("now", true);
    const synthetic = r.get("synthetic");
    if (synthetic === unknown) r.pending.add("synthetic");
    else if (synthetic !== true) oneOf(r, "receipts.protected", true);
  }
  function oneOf(r, key, ...choices) {
    const value = r.get(key);
    if (value === unknown) r.pending.add(key);
    else if (!choices.includes(value))
      r.errors.add("Unsupported or missing " + key);
  }
  messaging(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-secure-messaging diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
