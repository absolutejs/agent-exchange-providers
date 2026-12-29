// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-a2a",
    name: "createAgentExchangeA2aClient",
  },
];
function inspect(input, { absent, unknown }) {
  function a2a(r, c) {
    const extensions = c.members?.("agentCard.capabilities.extensions", "list");
    if (extensions) {
      const uris = extensions.map((e) => e.literal("uri"));
      if (
        !uris.includes(
          "https://github.com/absolutejs/agent-exchange/extensions/a2a/v1",
        )
      ) {
        if (uris.includes(unknown)) r.pending.add("extension URI");
        else r.errors.add("Advertise the Agent Exchange A2A extension");
      }
    } else if (r.get("agentCard.capabilities.extensions") === unknown)
      r.pending.add("agent card extensions");
    else r.errors.add("Provide Agent Exchange card extensions");
    r.callback("fetch", true);
    r.callback("authorizeWrite");
    if (c.returnLiteral?.("authorizeWrite") === true)
      r.errors.add("Return a scoped write grant");
  }
  a2a(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-a2a diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
