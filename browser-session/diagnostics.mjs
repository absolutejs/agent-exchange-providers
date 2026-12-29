// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  { from: "@absolutejs/browser-session", name: "createBrowserSessionPool" },
  {
    from: "@absolutejs/browser-session/health",
    name: "createBrowserSessionHealthChecks",
  },
  {
    from: "@absolutejs/browser-session/playwright",
    name: "applyBrowserHumanInput",
  },
  {
    from: "@absolutejs/browser-session/playwright",
    name: "createManagedChromiumLauncher",
  },
  { from: "@absolutejs/browser-session/playwright", name: "getBrowserFocus" },
  {
    from: "@absolutejs/browser-session/playwright",
    name: "maskedBrowserPreview",
  },
];
function inspect(input, { absent, unknown }) {
  function browserSession(r) {
    const {
      api,
      call,
      errors,
      warnings,
      pending,
      prod,
      range,
      optionalText,
      callback,
      secondary,
      secondCallback,
    } = r;
    if (api === "createBrowserSessionPool") {
      range("maximumSessions", 20);
      range("lifetimeMs", 3600000, 1000);
      if (prod && call.returnLiteral?.("authorize") === true)
        warnings.add(
          "Check the actor and session scope instead of authorizing every operation",
        );
    } else if (api === "createManagedChromiumLauncher") {
      range("maximumResponseBytes", 33554432, 1024);
      optionalText("executablePath");
    } else if (api === "createBrowserSessionHealthChecks") {
      callback("metrics");
      secondary("windowMs", 1);
      secondary("failAfter", 1);
      secondary("graceMs", 0);
      secondCallback("now");
      const checks = [
        "browser_session_launch",
        "browser_session_capacity",
        "browser_session_termination",
      ];
      for (const key of ["exclude", "describe"]) {
        const v = call.argumentLiteral?.(1, key);
        if (v === absent) continue;
        const members = call.argumentMembers?.(
          1,
          key,
          key === "exclude" ? "list" : "registry",
        );
        if (!members) {
          if (v === unknown) pending.add(key);
          else errors.add("Use a list for exclude and an object for describe");
          continue;
        }
        for (const member of members) {
          const name =
            key === "exclude" ? member.literal("$self") : member.name;
          if (name === unknown) pending.add(key);
          else if (typeof name !== "string" || !checks.includes(name))
            errors.add(
              "Choose a browser_session_launch, browser_session_capacity or browser_session_termination health check",
            );
          else if (
            prod &&
            key === "exclude" &&
            name === "browser_session_termination"
          )
            warnings.add(
              "Keep termination monitoring enabled to detect leaking browsers",
            );
        }
      }
      const opts = call.argumentLiteral?.(1);
      if (opts !== absent && opts !== unknown)
        errors.add("Pass health options as an object");
      const group = call.argumentLiteral?.(1, "group");
      if (group === unknown) pending.add("group");
      else if (group !== absent && (typeof group !== "string" || !group.trim()))
        errors.add("Supply a nonblank health group");
    } else {
      const page = call.argumentLiteral?.(0);
      if (page !== unknown) errors.add("Supply a Playwright page");
      else pending.add("live page");
      if (api !== "applyBrowserHumanInput") return;
      const origin = call.argumentLiteral?.(2);
      if (origin === unknown) pending.add("approved origin");
      else
        try {
          if (
            typeof origin !== "string" ||
            new URL(origin).origin !== origin ||
            !origin.startsWith("https://")
          )
            throw Error();
        } catch {
          errors.add("Pass the exact approved HTTPS origin without a path");
        }
      const field = (key) => call.argumentLiteral?.(1, key);
      function validate(key, valid, fix) {
        const v = field(key);
        if (v === unknown) pending.add(key);
        else if (!valid(v)) errors.add(fix);
      }
      const type = field("type");
      if (type === unknown) pending.add("input type");
      else if (type === "click") {
        for (const [key, max] of [
          ["x", 1280],
          ["y", 800],
        ])
          validate(
            key,
            (v) => typeof v === "number" && v >= 0 && v <= max,
            "Set " + key + " between 0 and " + max,
          );
      } else if (type === "scroll")
        validate(
          "deltaY",
          (v) => typeof v === "number" && Math.abs(v) <= 2000,
          "Use a scroll distance within 2000 pixels",
        );
      else if (type === "text") {
        validate(
          "focusId",
          (v) => typeof v === "string" && !!v.trim(),
          "Bind text to the current getBrowserFocus ID",
        );
        validate(
          "text",
          (v) => typeof v === "string" && v.length >= 1 && v.length <= 4096,
          "Supply 1–4096 characters",
        );
      } else if (type === "key")
        validate(
          "key",
          (v) =>
            typeof v === "string" &&
            /^(Enter|Tab|Backspace|Escape|Arrow(Up|Down|Left|Right)|Home|End)$/.test(
              v,
            ),
          "Use a supported navigation or editing key",
        );
      else errors.add("Choose click, scroll, text or key input");
    }
  }
  browserSession(input);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "browser-session diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
