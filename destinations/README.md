# `@absolutejs/agent-exchange-destinations`

Deterministic, interchangeable destination adapters for Agent Exchange.

The registry selects exactly one adapter using the request's exact HTTPS origin,
operation, and secret kind. Duplicate routes, origin lookalikes, non-tool-confined
requests, and results that reflect the protected value fail closed.

```ts
import { createAgentExchangeDestinationRegistry } from "@absolutejs/agent-exchange-destinations";

const destinations = createAgentExchangeDestinationRegistry([myAdapter]);
await destinations.submit({ plaintext, request, tenantId });
```

Adapters receive an isolated mutable copy of the protected bytes. The registry
clears that copy after submission; the caller remains responsible for clearing
its own buffer.

## Health

Each adapter is recorded under `agent_exchange_sink` as
`destination:<adapter id>`, so one broken site doesn't hide behind the others.
The router's error message stays fixed, and the adapter's error rides along as
its `cause`, so a refused key, an outage and a timeout are told apart. A result
that reflects the secret fails `agent_exchange_leaks` at once. Requires
`@absolutejs/agent-exchange` 0.6.5 or later as a peer.
