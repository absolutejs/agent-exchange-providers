// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-discovery",
    name: "discoverVerificationService",
  },
];
function inspect(input, { absent, unknown }) {
  function discovery(r) {
    const address = r.get("accountEmail");
    if (address === unknown) r.pending.add("mailbox");
    else if (
      typeof address !== "string" ||
      !/^\S+@[^@\s]+$/.test(address) ||
      address.split("@").length !== 2
    )
      r.errors.add("Provide a mailbox address");
    r.limit("now", 0);
  }
  discovery(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-discovery diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
