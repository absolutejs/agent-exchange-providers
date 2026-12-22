import { isDeepStrictEqual } from "node:util";
import {
  createPostgresToolLedger,
  TOOL_LEDGER_SCHEMA_SQL,
  type TransactionRunner,
} from "@absolutejs/reliability";
import {
  DEFAULT_EXCHANGE_MAX_TTL_MS,
  validateAgentExchangeRequest,
  exchangeRequestDigest,
  validateExchangeReceipt,
  type AgentExchangeRequest,
  type AgentExchangeReceipt,
  type ExchangeGuard,
  type ExchangeStep,
} from "@absolutejs/agent-exchange";
import type { createWebCryptoExchangeCodec } from "./codec";

export const EXCHANGE_OPERATIONS_SQL =
  TOOL_LEDGER_SCHEMA_SQL +
  `
CREATE TABLE IF NOT EXISTS absolute_exchange_grants(
 tenant text NOT NULL, caller text NOT NULL, exchange text NOT NULL,
 grant_id text NOT NULL, expires bigint NOT NULL, sealed text NOT NULL,
 issued_by text NOT NULL, issued_at timestamptz NOT NULL DEFAULT now(),
 revoked_at timestamptz, revoked_by text, reason text,
 PRIMARY KEY (tenant,exchange), UNIQUE(tenant,grant_id));
CREATE TABLE IF NOT EXISTS absolute_exchange_objects(
 tenant text NOT NULL, caller text NOT NULL, object_key text NOT NULL, sealed text NOT NULL,
 PRIMARY KEY(tenant,caller,object_key));
CREATE TABLE IF NOT EXISTS absolute_exchange_history(
 tenant text NOT NULL, exchange text NOT NULL, caller text NOT NULL,
 revision text NOT NULL, decision text NOT NULL CHECK(decision IN ('quarantine','archive')),
 reviewer text NOT NULL, reviewed_at timestamptz NOT NULL DEFAULT now(), sealed text NOT NULL,
 PRIMARY KEY(tenant,exchange));
CREATE OR REPLACE VIEW absolute_exchange_inventory AS
WITH ids AS (
 SELECT tenant_id,exchange_id FROM absolute_agent_exchange_requests
 UNION SELECT tenant_id,exchange_id FROM absolute_agent_exchange_broker_claims
 UNION SELECT tenant_id,exchange_id FROM absolute_agent_exchange_replay)
SELECT tenant_id,exchange_id, r.data AS request, c.data AS receipt, b.state AS broker,
 l.nonce IS NOT NULL AS replay,
 encode(sha256(convert_to(jsonb_build_array(r.data,c.data,to_jsonb(b),to_jsonb(l))::text,'UTF8')),'hex') AS revision
FROM ids LEFT JOIN absolute_agent_exchange_requests r USING(tenant_id,exchange_id)
LEFT JOIN absolute_agent_exchange_receipts c USING(tenant_id,exchange_id)
LEFT JOIN absolute_agent_exchange_broker_claims b USING(tenant_id,exchange_id)
LEFT JOIN absolute_agent_exchange_replay l USING(tenant_id,exchange_id);
`;
type Action =
  | ExchangeStep
  | "issue"
  | "revoke"
  | "inventory"
  | "migrate"
  | "inspect"
  | "pending"
  | "resolve";
type Scope = { tenantId: string; callerId: string };
type Approval = Scope & { actorId: string; allowed: true };
type Issue = {
  prepared: AgentExchangeRequest;
  authorizationId: string;
  expiresAt: number;
  steps: readonly ExchangeStep[];
};
type Review = {
  exchangeId: string;
  revision: string;
  reason: string;
  evidence: string;
} & (
  | { decision: "quarantine" }
  | {
      decision: "archive";
      receipt: AgentExchangeReceipt;
      requesterDeviceId: string;
      recipientDeviceId: string;
    }
);
type Host = Scope & {
  runner: TransactionRunner;
  codec: ReturnType<typeof createWebCryptoExchangeCodec>;
  authorize: (
    input: Scope & {
      action: Action;
      exchangeId?: string;
      grant?: Issue;
      review?: unknown;
    },
  ) => Promise<Approval | undefined>;
};
const check = (v: unknown) => {
  if (!v) throw Error("Exchange operation denied");
};
const id = (s: unknown) =>
  typeof s === "string" &&
  s.trim() !== "" &&
  s.length <= 512 &&
  !/[\u0000-\u001f\u007f]/u.test(s);
const steps = new Set([
  "source",
  "transport",
  "receive",
  "sink",
  "credential",
  "provider",
]);
const safe = async <T>(fn: () => Promise<T>) => {
  try {
    return await fn();
  } catch {
    throw Error("Exchange operation denied");
  }
};
export function createPostgresExchangeOperations<R = AgentExchangeReceipt>({
  tenantId,
  callerId,
  runner,
  codec,
  authorize,
}: Host) {
  check(
    id(tenantId) &&
      id(callerId) &&
      typeof runner?.transaction === "function" &&
      typeof authorize === "function" &&
      typeof codec?.seal === "function" &&
      typeof codec.open === "function",
  );
  const scope = { tenantId, callerId };
  async function permit(
    action: Action,
    detail: { exchangeId?: string; grant?: Issue; review?: unknown } = {},
  ) {
    const auth = await authorize(
      structuredClone({ ...scope, action, ...detail }),
    );
    check(
      auth?.tenantId === tenantId &&
        auth.callerId === callerId &&
        auth.allowed === true &&
        id(auth.actorId),
    );
    return auth!.actorId;
  }
  const ctx = (kind: string, key: string) =>
    JSON.stringify(["exchange.v1", tenantId, callerId, kind, key]);
  async function seal(kind: string, key: string, value: unknown) {
    const raw = JSON.stringify(value);
    check(raw && raw.length <= 65536);
    const blob = await codec.seal(raw, ctx(kind, key));
    check(
      typeof blob === "string" &&
        blob.length > 0 &&
        blob.length <= 400000 &&
        blob !== raw &&
        (await codec.open(blob, ctx(kind, key))) === raw,
    );
    return blob;
  }
  async function open(kind: string, key: string, blob: unknown) {
    check(typeof blob === "string" && blob.length <= 400000);
    return JSON.parse(await codec.open(String(blob), ctx(kind, key)));
  }
  const query = (sql: string, args: unknown[]) =>
    runner.transaction(async (db) => (await db.query(sql, args)).rows);
  const lock = async (
    db: Parameters<Parameters<TransactionRunner["transaction"]>[0]>[0],
    exchange: string,
  ) => {
    await db.query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", [
      JSON.stringify([tenantId, exchange]),
    ]);
  };
  function validate(g: Issue) {
    const now = Date.now();
    validateAgentExchangeRequest(g.prepared, {
      allowInsecureLocalhost: false,
      now,
      maxTtlMs: DEFAULT_EXCHANGE_MAX_TTL_MS,
    });
    check(
      id(g.authorizationId) &&
        id(g.prepared.exchangeId) &&
        Number.isSafeInteger(g.expiresAt) &&
        g.expiresAt > now &&
        g.expiresAt <= g.prepared.expiresAt &&
        Array.isArray(g.steps) &&
        g.steps.length > 0 &&
        g.steps.length <= steps.size &&
        g.steps.every((x) => steps.has(x)) &&
        new Set(g.steps).size === g.steps.length,
    );
  }
  const active =
    "SELECT grant_id,expires,sealed FROM absolute_exchange_grants WHERE tenant=$1 AND caller=$2 AND exchange=$3 AND revoked_at IS NULL AND expires>extract(epoch from clock_timestamp())*1000";
  const guard: Exclude<ExchangeGuard, string> = Object.freeze({
    ...scope,
    projectReference: "omit" as const,
    authorize: async (
      input: Scope & { exchangeId: string; step: ExchangeStep },
    ) =>
      safe(async () => {
        const { exchangeId, step } = input;
        check(
          input.tenantId === tenantId &&
            input.callerId === callerId &&
            id(exchangeId) &&
            steps.has(step),
        );
        const args = [tenantId, callerId, exchangeId];
        const [row] = await query(active, args);
        const grant: Issue = await open("grant", exchangeId, row?.sealed);
        validate(grant);
        check(
          grant.steps.includes(step) &&
            grant.prepared.exchangeId === exchangeId &&
            grant.authorizationId === row!.grant_id &&
            grant.expiresAt === Number(row!.expires),
        );
        await permit(step, { exchangeId, grant });
        check(
          (
            await query(
              active + " AND sealed=$4 AND grant_id=$5 AND expires=$6",
              [...args, row!.sealed, grant.authorizationId, grant.expiresAt],
            )
          ).length === 1,
        );
        validate(grant);
        return grant;
      }),
  });
  const ledger = createPostgresToolLedger<R>({
    runner,
    tenant: tenantId,
    account: callerId,
    results: {
      async save(key, value) {
        await query(
          "INSERT INTO absolute_exchange_objects(tenant,caller,object_key,sealed) VALUES($1,$2,$3,$4)",
          [tenantId, callerId, key, await seal("result", key, value)],
        );
      },
      async load(key) {
        const [row] = await query(
          "SELECT sealed FROM absolute_exchange_objects WHERE tenant=$1 AND caller=$2 AND object_key=$3",
          [tenantId, callerId, key],
        );
        return open("result", key, row?.sealed);
      },
    },
  });
  const history =
    "SELECT * FROM absolute_exchange_inventory WHERE tenant_id=$1 AND exchange_id=$2";
  return Object.freeze({
    guard,
    ledger: Object.freeze({ durable: true as const, execute: ledger.execute }),
    pending: () =>
      safe(async () => {
        await permit("pending");
        return ledger.pending();
      }),
    resolve: (
      value: Omit<Parameters<typeof ledger.resolve>[0], "actor"> &
        ({ decision: "confirm"; result: R } | { decision: "no-effect" }),
    ) =>
      safe(async () => {
        const review = structuredClone(value);
        const actor = await permit("resolve", { review });
        await ledger.resolve({ ...review, actor });
      }),
    issue: (value: Issue) =>
      safe(async () => {
        const grant = structuredClone(value);
        validate(grant);
        const exchangeId = grant.prepared.exchangeId;
        const sealed = await seal("grant", exchangeId, grant);
        const actor = await permit("issue", { exchangeId, grant });
        await runner.transaction(async (db) => {
          await lock(db, exchangeId);
          const [old] = (await db.query(history, [tenantId, exchangeId])).rows;
          if (old)
            check(
              !old.receipt &&
                !old.broker &&
                !old.replay &&
                old.request &&
                (await exchangeRequestDigest(
                  old.request as AgentExchangeRequest,
                )) === (await exchangeRequestDigest(grant.prepared)),
            );
          validate(grant);
          check(
            (
              await db.query(
                "INSERT INTO absolute_exchange_grants(tenant,caller,exchange,grant_id,expires,sealed,issued_by) SELECT $1,$2,$3,$4,$5,$6,$7 WHERE NOT EXISTS(SELECT 1 FROM absolute_exchange_history WHERE tenant=$1 AND exchange=$3) AND $5::bigint>extract(epoch from clock_timestamp())*1000 RETURNING exchange",
                [
                  tenantId,
                  callerId,
                  exchangeId,
                  grant.authorizationId,
                  grant.expiresAt,
                  sealed,
                  actor,
                ],
              )
            ).rows.length === 1,
          );
        });
      }),
    revoke: (exchangeId: string, authorizationId: string, reason: string) =>
      safe(async () => {
        check(id(exchangeId) && id(authorizationId) && id(reason));
        const actor = await permit("revoke", {
          exchangeId,
          review: { authorizationId, reason },
        });
        check(
          (
            await query(
              "UPDATE absolute_exchange_grants SET revoked_at=clock_timestamp(),revoked_by=$5,reason=$6 WHERE tenant=$1 AND caller=$2 AND exchange=$3 AND grant_id=$4 AND revoked_at IS NULL RETURNING exchange",
              [tenantId, callerId, exchangeId, authorizationId, actor, reason],
            )
          ).length === 1,
        );
      }),
    inventory: (after = "", limit = 100) =>
      safe(async () => {
        check(
          (after === "" || id(after)) &&
            Number.isInteger(limit) &&
            limit >= 1 &&
            limit <= 500,
        );
        await permit("inventory");
        return query(
          `SELECT exchange_id,i.revision,request IS NOT NULL AS has_request,receipt IS NOT NULL AS has_receipt,broker,replay,h.decision AS reviewed FROM absolute_exchange_inventory i LEFT JOIN absolute_exchange_history h ON h.tenant=i.tenant_id AND h.exchange=i.exchange_id WHERE i.tenant_id=$1 AND exchange_id>$2 AND NOT EXISTS(SELECT 1 FROM absolute_exchange_grants g WHERE g.tenant=i.tenant_id AND g.exchange=i.exchange_id) ORDER BY exchange_id LIMIT $3`,
          [tenantId, after, limit],
        );
      }),
    migrate: (value: Review) =>
      safe(async () => {
        const review = structuredClone(value),
          { exchangeId, revision, decision } = review;
        check(
          id(exchangeId) &&
            id(review.reason) &&
            id(review.evidence) &&
            /^[a-f0-9]{64}$/.test(revision) &&
            (decision === "archive" || decision === "quarantine"),
        );
        const [row] = await query(history, [tenantId, exchangeId]);
        check(row?.revision === revision);
        if (decision === "archive") {
          const req = row!.request as AgentExchangeRequest;
          check(
            id(review.requesterDeviceId) &&
              id(review.recipientDeviceId) &&
              req.requester.deviceId === review.requesterDeviceId &&
              req.recipient.deviceId === review.recipientDeviceId &&
              req.exchangeId === exchangeId,
          );
          validateAgentExchangeRequest(req, {
            allowInsecureLocalhost: false,
            maxTtlMs: DEFAULT_EXCHANGE_MAX_TTL_MS,
            now: req.createdAt,
          });
          const digest = await exchangeRequestDigest(req);
          validateExchangeReceipt(review.receipt, req, digest, Date.now());
          check(
            !("reference" in review.receipt) &&
              isDeepStrictEqual(row!.receipt, review.receipt),
          );
        }
        const sealed = await seal("history", exchangeId, review);
        const actor = await permit("migrate", { exchangeId, review });
        await runner.transaction(async (db) => {
          await lock(db, exchangeId);
          check(
            (
              await db.query(
                `INSERT INTO absolute_exchange_history(tenant,caller,exchange,revision,decision,reviewer,sealed)
 SELECT $1,$2,$3,$4,$5,$6,$7 FROM absolute_exchange_inventory WHERE tenant_id=$1 AND exchange_id=$3 AND revision=$4 AND NOT EXISTS(SELECT 1 FROM absolute_exchange_grants WHERE tenant=$1 AND exchange=$3) RETURNING exchange`,
                [
                  tenantId,
                  callerId,
                  exchangeId,
                  revision,
                  decision,
                  actor,
                  sealed,
                ],
              )
            ).rows.length === 1,
          );
        });
      }),
    inspect: (exchangeId: string): Promise<Review> =>
      safe(async () => {
        check(id(exchangeId));
        await permit("inspect", { exchangeId });
        const [row] = await query(
          "SELECT sealed FROM absolute_exchange_history WHERE tenant=$1 AND caller=$2 AND exchange=$3",
          [tenantId, callerId, exchangeId],
        );
        return open("history", exchangeId, row?.sealed);
      }),
  });
}
