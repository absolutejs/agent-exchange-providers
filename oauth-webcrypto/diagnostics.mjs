// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-oauth-webcrypto",
    name: "createWebCryptoDpopProofSigner",
    methods: ["createProof"],
  },
];
function inspect(input, { absent, unknown }) {
  function proofSigner(r, c) {
    if (!c.method) {
      if (r.get("keyPair") !== absent) signingKey(r, c, "keyPair.privateKey");
      return;
    }
    const method = r.get("htm"),
      nonce = r.get("nonce");
    const target = r.get("htu");
    if (target === unknown) r.pending.add("htu");
    else {
      const url = typeof target === "string" ? URL.parse(target) : null;
      if (!url || url.protocol !== "https:" || url.username || url.password)
        r.errors.add("Use an HTTPS proof target without credentials");
    }
    if (method === unknown) r.pending.add("htm");
    else if (typeof method !== "string" || !/^[A-Z]+$/.test(method))
      r.errors.add("Use an uppercase HTTP method");
    if (nonce === unknown) r.pending.add("nonce");
    else if (
      nonce !== absent &&
      (typeof nonce !== "string" || !nonce.length || nonce.length > 1024)
    )
      r.errors.add("Invalid nonce length");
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
  proofSigner(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-oauth-webcrypto diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
