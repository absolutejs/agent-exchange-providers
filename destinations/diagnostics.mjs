// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  {
    from: "@absolutejs/agent-exchange-destinations",
    name: "createAgentExchangeDestinationRegistry",
    methods: ["submit"],
  },
];
function inspect(input, { absent, unknown }) {
  function destinations(r, c) {
    function id(v) {
      identifier(r, "destination identifier", v);
      if (
        typeof v === "string" &&
        (v.trim() !== v || /[\x00-\x1f\x7f]/.test(v))
      )
        r.errors.add(
          "Remove surrounding whitespace and control characters from destination identifiers",
        );
    }
    if (!c.method) {
      const rows = c.members?.("$self", "list");
      if (!rows) r.pending.add("destination registry");
      for (const row of rows ?? []) {
        id(row.literal("descriptor.id"));
        for (const key of ["descriptor.operations", "descriptor.secretKinds"])
          for (const value of row.list?.(key) ?? []) id(value);
      }
      return;
    }
    confined(r);
    for (const key of [
      "tenantId",
      "request.secretKind",
      "request.resource.operation",
    ])
      id(r.get(key));
    const origin = r.get("request.resource.origin");
    if (origin === unknown) r.pending.add("destination origin");
    else if (
      typeof origin !== "string" ||
      !origin.startsWith("https://") ||
      URL.parse(origin)?.origin !== origin
    )
      r.errors.add("Use an exact HTTPS destination origin");
    const rows = c.receiverMembers?.("$self");
    if (!rows) {
      r.pending.add("destination routes");
      return;
    }
    let unresolved = false;
    for (const row of rows) {
      const host = row.literal("descriptor.origin"),
        ops = row.list?.("descriptor.operations"),
        kinds = row.list?.("descriptor.secretKinds");
      if (
        host === unknown ||
        !ops ||
        !kinds ||
        ops.includes(unknown) ||
        kinds.includes(unknown)
      ) {
        unresolved = true;
        continue;
      }
      if (
        host === origin &&
        ops.includes(r.get("request.resource.operation")) &&
        kinds.includes(r.get("request.secretKind"))
      )
        return;
    }
    if (unresolved) r.pending.add("destination routes");
    else if (!r.pending.size) r.errors.add("No matching destination route");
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
  destinations(input, input.call);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "agent-exchange-destinations diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
