// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-broker",
    name: "createTokenConfinedBroker",
    methods: ["execute"],
  },
];
function inspect(input, { absent, unknown }) {
  function broker(r, c) {
    if (!c.method) {
      r.callback("now", true);
      return;
    }
    confined(r);
    for (const key of [
      "tenantId",
      "request.exchangeId",
      "request.requester.subject",
      "request.resource.operation",
      "request.resource.provider",
      "request.resource.accountRef",
    ])
      identifier(r, key, r.get(key));
    if (r.get("request.assurance.approval") === "standing-mandate")
      identifier(r, "request.mandateId", r.get("request.mandateId"));
    const tenant = c.receiverLiteral?.("guard.tenantId");
    if (typeof tenant === "string") same(r, "tenantId", tenant);
  }
  function confined(r) {
    oneOf(r, "request.maximumUses", 1);
    oneOf(r, "request.processingMode", "tool-confined");
    oneOf(
      r,
      "request.assurance.approval",
      "standing-mandate",
      "webauthn-verifier-bound",
    );
    oneOf(r, "request.assurance.execution", "purpose-bound");
    oneOf(r, "request.assurance.credential", "token-confined-broker");
  }
  function oneOf(r, key, ...choices) {
    const value = r.get(key);
    if (value === unknown) r.pending.add(key);
    else if (!choices.includes(value))
      r.errors.add("Unsupported or missing " + key);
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
  function same(r, key, other) {
    const value = r.get(key);
    if (value === unknown || other === unknown) r.pending.add(key);
    else if (typeof value !== "string" || !value || value !== other)
      r.errors.add("Mismatched " + key);
  }
  broker(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-broker diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
