# `@absolutejs/agent-exchange-broker`

Executes one passkey-approved, purpose-bound Agent Exchange operation while
confining an upstream bearer access token to deterministic provider code. The
token is never returned to either agent, placed in the request, or serialized in
the receipt.

This assurance is deliberately weaker than a DPoP or mTLS sender-constrained
access token: compromise of the broker process can expose a live bearer token.
Use tenant-isolated encrypted credential storage, an atomic durable store,
restricted egress, short expiries, revocation, and aggressive rate limits.

The broker also accepts
`standing-mandate + token-confined-broker + purpose-bound` after the host has
cryptographically authorized and atomically consumed the request's separate
`mandateId`. The broker does not verify mandates itself.

## Health checks

The broker records its store, credential resolver and provider calls for
`agent_exchange_broker` in `@absolutejs/agent-exchange/health`'s
`createAgentExchangeHealthChecks`, beside the exchange's own checks. Nothing to
wire up. A credential that resolves already expired is recorded as `expired`
and only warns unless it keeps happening. A provider result that echoes the
token fails `agent_exchange_leaks` at once. Requires
`@absolutejs/agent-exchange` 0.6.2 or later.

## Migration to 0.5.0

Supply a trusted guard, durable Reliability ledger and current store.available check. Treat old claims as blocked. Reconcile started work before migration. The synthetic mode is only for offline tests. See the Agent Exchange 0.8 migration guide for review and recovery.
