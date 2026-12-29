// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  { from: "@absolutejs/agent-exchange-local", name: "clipboardServiceProfile" },
];
function inspect(input, { absent, unknown }) {
  function clipboard(r, c) {
    for (const key of [
      "permission.id",
      "permission.label",
      "permission.revision",
      "permission.adapterRevision",
      "permission.grant.operation",
      "permission.grant.purpose",
      "email.id",
    ])
      r.text(key);
    const ops = c.members?.("email.operations", "list");
    if (!ops && r.get("email.operations") === unknown)
      r.pending.add("email operations");
    else if (!ops?.length) r.errors.add("Supply email operations");
    for (const op of ops ?? [])
      identifier(r, "email operation", op.literal("$self"));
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
  clipboard(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-local diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
