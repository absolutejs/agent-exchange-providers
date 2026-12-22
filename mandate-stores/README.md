# `@absolutejs/agent-exchange-mandate-stores`

Atomic PostgreSQL and Redis implementations of the
`AgentExchangeMandateStore` contract. They register signed mandates, reject
unknown or expired records, consume each exchange ID once, enforce total use
limits, and make revocation effective before later execution.

Apply `AGENT_EXCHANGE_MANDATE_POSTGRES_MIGRATION` before constructing the
PostgreSQL adapter. The Redis adapter uses single Lua scripts for each state
transition and expiry at the mandate deadline.

This is an experimental `0.x` package and has not been independently audited.

## Migration to 0.3.0

Stop old consumers and reissue mandates. Keep existing consumed IDs as fences. Supply the exact requestDigest on each use. The synthetic mode is only for offline tests. See the Agent Exchange 0.8 migration guide for review and recovery.
