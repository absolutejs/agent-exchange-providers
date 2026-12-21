/**
 * `@absolutejs/browser-session/health` — health checks for a browser session
 * pool, for `@absolutejs/health`. Each check is described, so a status page
 * can import it. All of them are for the team.
 *
 *   const pool = createBrowserSessionPool({ ... });
 *   const checker = createHealthChecker({
 *     checks: createBrowserSessionHealthChecks(pool),
 *   });
 *
 * The pool counts its own launches, refusals for capacity and browsers that
 * didn't confirm they closed; these checks read those numbers. Messages carry
 * counts only: never an owner, account, origin or page.
 */
import type {
  CheckResult,
  HealthCheckDefinition,
  HealthDescription,
  HealthStatus,
} from "@absolutejs/health";

/** What a pool's `metrics()` reports. */
export type BrowserSessionPoolMetrics = {
  capacity: number;
  capacityRefusals: number;
  consecutiveLaunchFailures: number;
  lastCapacityRefusalAt?: number;
  lastLaunchAt?: number;
  lastLaunchFailureAt?: number;
  launchFailures: number;
  launches: number;
  occupied: number;
  stopped: boolean;
  terminationFailures: number;
};

export type BrowserSessionHealthCheckName =
  | "browser_session_launch"
  | "browser_session_capacity"
  | "browser_session_termination";

export type BrowserSessionHealthOptions = {
  /** Suggested status page heading, for checks you make public. */
  group?: string;
  /** How far back a failed launch or a refusal counts. Default 15 min. */
  windowMs?: number;
  /** Launches in a row that fail the launch check. Default 3. */
  failAfter?: number;
  /** After the checks are created, how long a failing launch or capacity
   *  check passes (with `observed.wouldBe`). Default 2 min. Browsers that
   *  didn't close are never graced. */
  graceMs?: number;
  /** Leave out checks. */
  exclude?: readonly BrowserSessionHealthCheckName[];
  /** Per check: change its title, impact, audience, group or summary. */
  describe?: Partial<
    Record<BrowserSessionHealthCheckName, Partial<HealthDescription>>
  >;
  /** Clock, for tests. */
  now?: () => number;
};

const SOURCE = "@absolutejs/browser-session";
const MINUTE = 60_000;

const verdict = (
  status: HealthStatus,
  message: string,
  observed: Record<string, unknown>,
): CheckResult => ({ message, observed, status });

const plural = (count: number, one: string, many: string) =>
  `${count} ${count === 1 ? one : many}`;

export const createBrowserSessionHealthChecks = (
  pool: { metrics: () => BrowserSessionPoolMetrics },
  options: BrowserSessionHealthOptions = {},
): HealthCheckDefinition[] => {
  const now = options.now ?? Date.now;
  const createdAt = now();
  const windowMs = options.windowMs ?? 15 * MINUTE;
  const failAfter = options.failAfter ?? 3;
  const graceMs = options.graceMs ?? 2 * MINUTE;
  const excluded = new Set(options.exclude ?? []);
  const inWindow = `in the last ${Math.round(windowMs / MINUTE)} min`;
  const recent = (at: number | undefined) =>
    at !== undefined && at >= now() - windowMs;

  const checks: HealthCheckDefinition[] = [];
  const add = (
    name: BrowserSessionHealthCheckName,
    description: HealthDescription,
    check: () => CheckResult,
    graced = true,
  ) => {
    if (excluded.has(name)) return;
    const audience =
      options.describe?.[name]?.audience ?? description.audience ?? "team";
    checks.push({
      check: () => {
        const result = check();
        return graced && result.status !== "pass" && now() - createdAt < graceMs
          ? verdict("pass", `Starting: ${result.message}`, {
              ...result.observed,
              wouldBe: result.status,
            })
          : result;
      },
      describe: {
        ...(options.group && audience === "public" && { group: options.group }),
        ...description,
        ...options.describe?.[name],
        audience,
        source: SOURCE,
      },
      kind: "readiness",
      name,
    });
  };

  add(
    "browser_session_launch",
    {
      impact: "partial_outage",
      summary:
        "Browsers fail to start, so no new browser session can open. A launch the pool cut short (stopped, expired) doesn't count.",
      title: "Browser sessions start",
    },
    () => {
      const metrics = pool.metrics();
      const observed = {
        consecutiveFailures: metrics.consecutiveLaunchFailures,
        failures: metrics.launchFailures,
        launches: metrics.launches,
      };
      if (metrics.consecutiveLaunchFailures >= failAfter)
        return verdict(
          "fail",
          `Browsers failed to start ${plural(metrics.consecutiveLaunchFailures, "time", "times")} in a row`,
          observed,
        );
      if (recent(metrics.lastLaunchFailureAt))
        return verdict(
          "warn",
          `A browser failed to start ${inWindow}`,
          observed,
        );
      return verdict("pass", "Browsers start", observed);
    },
  );

  add(
    "browser_session_capacity",
    {
      impact: "degraded",
      summary:
        "Every browser session is in use and new ones are turned away, or the pool has stopped.",
      title: "Browser session capacity",
    },
    () => {
      const metrics = pool.metrics();
      const observed = {
        capacity: metrics.capacity,
        occupied: metrics.occupied,
        refusals: metrics.capacityRefusals,
      };
      if (metrics.stopped)
        return verdict(
          "fail",
          "The browser session pool has stopped",
          observed,
        );
      if (recent(metrics.lastCapacityRefusalAt))
        return verdict(
          "warn",
          `All ${plural(metrics.capacity, "browser session was", "browser sessions were")} in use ${inWindow}, and new ones were turned away`,
          observed,
        );
      return verdict(
        "pass",
        `${metrics.occupied} of ${plural(metrics.capacity, "browser session", "browser sessions")} in use`,
        observed,
      );
    },
  );

  add(
    "browser_session_termination",
    {
      impact: "degraded",
      summary:
        "A browser didn't confirm it closed, so its process may still be running and holding memory until the pool restarts.",
      title: "Browser sessions close",
    },
    () => {
      const metrics = pool.metrics();
      const observed = { unconfirmed: metrics.terminationFailures };
      return metrics.terminationFailures > 0
        ? verdict(
            "fail",
            `${plural(metrics.terminationFailures, "browser", "browsers")} didn't confirm ${metrics.terminationFailures === 1 ? "it" : "they"} closed; ${metrics.terminationFailures === 1 ? "its process" : "their processes"} may still be running`,
            observed,
          )
        : verdict("pass", "Browsers close when their sessions end", observed);
    },
    false,
  );

  return checks;
};
