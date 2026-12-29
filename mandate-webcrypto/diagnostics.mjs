// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-mandate-webcrypto",
    name: "createWebCryptoMandateJwsSigner",
  },
];
function inspect(input, { absent, unknown }) {
  function mandateSigner(r, c) {
    signingKey(r, c, "privateKey");
  }
  function signingKey(r, c, path) {
    if (!c.objectLiteral?.(path)) {
      r.pending.add("signing key");
      return;
    }
    oneOf(r, path + ".type", "private");
    oneOf(r, path + ".extractable", false);
    oneOf(r, path + ".algorithm.name", "ECDSA");
    oneOf(r, path + ".algorithm.namedCurve", "P-256");
    const usages = c
      .members?.(path + ".usages", "list")
      ?.map((v) => v.literal("$self"));
    if (
      (!usages && r.get(path + ".usages") === unknown) ||
      usages?.includes(unknown)
    )
      r.pending.add("key usages");
    else if (!usages?.includes("sign")) r.errors.add("Require signing usage");
    r.pending.add("Verify the actual CryptoKey at runtime");
  }
  function oneOf(r, key, ...choices) {
    const value = r.get(key);
    if (value === unknown) r.pending.add(key);
    else if (!choices.includes(value))
      r.errors.add("Unsupported or missing " + key);
  }
  mandateSigner(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-mandate-webcrypto diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
