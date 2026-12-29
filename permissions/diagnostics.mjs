// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-permissions",
    name: "createAgentExchangePermissionManager",
  },
  {
    from: "@absolutejs/agent-exchange-permissions",
    name: "createPostgresAgentExchangePermissionStore",
  },
];
function inspect(input, { absent, unknown }) {
  function permissions(r, c) {
    if (
      c.name === "createAgentExchangePermissionManager" &&
      c.objectLiteral?.("store")
    )
      r.callback("store.list");
    if (c.name === "createPostgresAgentExchangePermissionStore") {
      permissionText(r, r.get("tenantId"));
      if (r.object("client")) r.callback("client.query");
      return;
    }
    r.callback("now", true);
    for (const profile of c.members?.("profiles", "list") ?? [])
      for (const key of [
        "id",
        "revision",
        "label",
        "adapterRevision",
        "grant.origin",
        "grant.operation",
        "grant.provider",
        "grant.purpose",
        "grant.risk",
        "grant.secretKind",
      ])
        permissionText(r, profile.literal(key));
  }
  function permissionText(r, v) {
    if (v === unknown) r.pending.add("permission scope");
    else if (
      typeof v !== "string" ||
      !v.trim() ||
      v.length > 2048 ||
      v.includes("*")
    )
      r.errors.add("Use bounded permission fields without wildcards");
  }
  permissions(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-permissions diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
