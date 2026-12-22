# @absolutejs/agent-exchange-postgres

PostgreSQL persistence for Agent Exchange request metadata, receipts, recipient
replay protection, and token-confined broker execution claims.

Apply `AGENT_EXCHANGE_POSTGRES_MIGRATION` during deployment. Create stores with
`createPostgresAgentExchangeStores({ client, tenantId })`; the client implements
`query(sql, parameters)` returning `{ rows, rowCount }`. All operations bind the
configured tenant. Broker calls for another tenant fail closed.

The application must authorize requests with Agency and verify standing mandates
before executing a broker. These stores are persistence, not authorization.
Use `@absolutejs/agent-exchange-mandate-stores` for signed mandate use limits and
revocation, and the Agency PostgreSQL adapter for execution leases.

Requests and receipts are immutable first-writer records. Replay protection rejects
any second delivery for the same exchange, even with a different nonce. Broker
claims must be reconciled after an error or an unknown outcome. Only after verified no effect may you
create a newly authorized exchange. Revocation before a claim leaves a
tombstone so a later claim cannot start execution. Revocation cannot cancel a
provider operation that has already begun.

Only declared metadata is persisted. Do not put tokens, codes, message bodies or
other secrets in declared metadata fields. Optional free-form receipt references
are deliberately omitted. The stores do not persist payloads or provider tokens.
Expired metadata and tombstones may be pruned only after all corresponding leases,
requests and envelopes have expired; no automatic deletion is enabled.

Run `bun run check:package`. Set `AGENT_EXCHANGE_TEST_DATABASE_URL` to run the real
PostgreSQL concurrency tests in an isolated temporary schema.

## Health

The stores record themselves into `@absolutejs/agent-exchange/health`
(`agent_exchange_store`, `agent_exchange_replay`, `agent_exchange_broker`),
under the same names the sender, receiver and broker use, so a call is recorded
once whether it comes through them or straight from your app. Invalid input from
the caller isn't counted against the database.

## Migration to 0.3.0

Quarantine legacy receipts and broker claims offline. Reuse the tables for digest-only receipt fences. Run Reliability TOOL_LEDGER_SCHEMA_SQL separately and configure protected results for the new execution ledger. The synthetic mode is only for offline tests. See the Agent Exchange 0.8 migration guide for review and recovery.

## PostgreSQL operations in 0.4

Apply `AGENT_EXCHANGE_POSTGRES_MIGRATION` followed by `EXCHANGE_OPERATIONS_SQL` under the schema owner. The second migration includes Reliability's tool ledger tables. Use a dedicated schema for Exchange to isolate review queues from unrelated tool workloads. Give live callers no direct table access. A transaction runner must commit before returning and must never retry a callback. Use a pool with more than one connection.

```ts
import {
  createPostgresExchangeOperations,
  createWebCryptoExchangeCodec,
} from "@absolutejs/agent-exchange-postgres";

const codec = createWebCryptoExchangeCodec({ activeKeyId, keys });
const ops = createPostgresExchangeOperations({
  tenantId: verifiedTenant,
  callerId: verifiedCaller,
  runner,
  codec,
  authorize: checkCurrentPermission,
});
await ops.issue({
  prepared,
  authorizationId,
  expiresAt: Math.min(consent.expiresAt, prepared.expiresAt),
  steps: ["receive", "sink"],
});
const receiver = createAgentExchangeReceiver({
  guard: ops.guard,
  ledger: ops.ledger,
  consent: consentVerifier,
  e2ee,
  sink,
});
```

Bind the factory to a trusted tenant and caller. For every action, independently authenticate the current actor and check permission for the exact input against live grants, policy, devices, consent and mandate state. Return `{tenantId, callerId, actorId, allowed: true}` only on success. Deny unknown actions. Restrict issue, revoke, inventory, migrate, inspect, pending and resolve to authorized roles. Inventory covers the entire tenant. Never accept a grant or scope directly from a client. Use stable opaque identifiers and evidence references. Keep secrets and personal data out of audit reasons.

Issue once per tenant and exchange. Select only needed steps. Senders use source and transport, brokers use credential and provider, and receivers including clipboard use receive and sink. Share a grant across authorized steps for the same principal. Use independent authorities at each trust boundary. Pass the broker receipt type as the factory type parameter for brokers. Grant lifetime is bounded by the request and the five-minute validation window. Use `ops.revoke(exchangeId, authorizationId, reason)` for an issued grant. Host checks must deny withdrawn authority even before issuance. Revocation cannot undo an external send already in progress.

Supply a Map of non-exportable AES-GCM 256-bit CryptoKeys with encrypt and decrypt usages. Rotate by adding a fresh key ID and making it active. Retain previous keys for reads until protected records and backups expire. A managed key service may implement the same async seal and open interface. Authenticate the supplied context and use independent keys across environments. The codec also works with Exchange Secure Messaging stores. Inspect ciphertext size against the messaging store's limit.

## Offline review

1. Stop writers and inventory existing request, receipt, broker and replay tables. Call `ops.inventory(after, limit)` with an empty initial cursor. Advance using the last exchange_id. The default page size is 100 and the maximum is 500. This is a read-only tenant scan. Inventory detached messaging stores and external sinks separately. Keep legacy stores isolated.
2. Review the original evidence independently. Pass exchangeId, revision, reason and evidence to `ops.migrate`. Select decision `archive` only with the exact submitted receipt, matching requesterDeviceId and recipientDeviceId and verified request digest. Select `quarantine` for missing or ambiguous evidence, including digest-only receipts. Stale revisions and repeated decisions are rejected. Verify protected review data with `ops.inspect(exchangeId)`. Neither decision sends a message or grants execution.
3. For live uncertainty, stop active workers, inspect `ops.pending()` and verify the provider outcome. Use `ops.resolve` with the original business key, review ID, evidence, reason and either confirm plus the verified result or no-effect. Only verified no effect permits a newly authorized exchange with fresh IDs and a new mandate where applicable. Never automatically resend. Keep the sender's Agency review separate.

Run `bash postgres/tests/verifyDelivery.sh` from the provider repository root to test with disposable local PostgreSQL and Redis containers.

Original records remain untouched. Restrict legacy access and retain them under the host retention policy. Both review decisions permanently block new grants for the reviewed ID.
