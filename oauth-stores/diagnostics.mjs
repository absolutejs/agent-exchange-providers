// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-oauth-stores",
    name: "createRedisOAuthAuthorizationSessionStore",
  },
];
function inspect(input, { absent, unknown }) {
  function sessionStore(r) {
    prefix(r);
    r.callback("now", true);
    if (r.object("sealer")) {
      r.callback("sealer.seal");
      r.callback("sealer.open");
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
  sessionStore(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-oauth-stores diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
