// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-google",
    name: "GOOGLE_GMAIL_OAUTH_PROVIDER",
  },
];
function inspect(input, { absent, unknown }) {
  function google(r, c) {
    if (!c.asValue) r.errors.add("Use the Gmail descriptor as a value");
    else
      r.warnings.add(
        "The pinned Gmail descriptor lacks pushed authorization, rich authorization requests, resource indicators and sender-constrained access tokens",
      );
  }
  google(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-google diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
