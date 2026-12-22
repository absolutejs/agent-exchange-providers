# `@absolutejs/agent-exchange-secure-messaging-stores`

Tenant-scoped, atomic receipt stores for
`@absolutejs/agent-exchange-secure-messaging`. The package provides memory,
Redis, and PostgreSQL implementations behind the same receipt-store contract.

```ts
const receipts = createRedisAgentExchangeReceiptStore({
  client: redisAdapter,
  tenantId: authenticatedTenant.id,
});
```

The tenant is bound when a store is constructed; callers cannot select a tenant
per operation. Tenant and exchange identifiers are SHA-256 digested before use
in keys. Receipts are strictly parsed, size bounded, expiration aware, and
compared as canonical JSON. Saving an identical receipt and expiry returns
`duplicate`; any different receipt or expiry for that live key returns
`conflict`.

## Redis adapter

Implement `get(key)` and `eval(script, keys, arguments_)` with the official
client of your choice. The exported Lua script performs compare-or-insert and
absolute expiration (`PXAT`) as one Redis operation. Do not replace it with a
client-side `GET` followed by `SET`.

## PostgreSQL adapter and migration

Run `AGENT_EXCHANGE_RECEIPT_POSTGRES_MIGRATION` through your normal migration
system before constructing the store. The same idempotent SQL ships at the
exported `./migrations/postgres.sql` package subpath for migration tools. Pass a
client with a parameterized `query(text, values)` method. Save uses one `INSERT ... ON CONFLICT ...
RETURNING` statement, including a random per-attempt token, to distinguish a new
write from duplicate and conflicting concurrent writes without a read/write
race.

Call `deleteExpired({ now })` from a repeatable maintenance job until it returns
zero. It deletes at most 1,000 rows per call by default; `batchSize` is bounded
to 10,000. Redis expiry is automatic.

The memory store is process-local and intended for tests and examples only.

Licensed under Apache-2.0.

## Migration to 0.2.0

Drain old writers and quarantine v2 records. Require a host codec with authenticated seal and open bound to the supplied tenant, exchange and expiry context. Use a protected key service, rotate keys with read compatibility and never import plaintext as verified. The synthetic mode is only for offline tests. See the Agent Exchange 0.8 migration guide for review and recovery.

## Secure Messaging 0.8 migration

Upgrade the Exchange messaging adapter and stores together. Construct one write handler per receiving device with a protected, durable reply ledger and a live authorize callback for the verified tenant, device, sender and exact frame. Pass the returned object to receiveAndHandle. Keep request and receipt authorization, device-bound receipt storage and Exchange execution claims in place. Reconcile old pending deliveries before cutover. Review ambiguous outcomes against the receiver before confirming exact replies or establishing no effect and issuing fresh approval.
