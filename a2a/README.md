# `@absolutejs/agent-exchange-a2a`

Interoperable A2A client and server adapters for Agent Exchange. The adapter
discovers an A2A 1.0 Agent Card, requires the Agent Exchange extension to be
advertised, activates it through `A2A-Extensions`, and places only the core
package's opaque safe reference in task history. Dedicated cards can require the
extension; shared cards can advertise it as optional.

The server authenticates the caller through the host-supplied A2A authorization
function, then passes that verified caller and opaque reference to a deterministic
executor. The executor must resolve the full request from trusted server state,
verify the OAuth delegation and any signed standing mandate, and authorize it
before source access. Results are projected into a bounded redacted receipt.

```ts
import {
  connectAgentExchangeA2a,
  createAgentExchangeA2aHandler,
} from "@absolutejs/agent-exchange-a2a";
```

## Prepared exchanges

A recipient that needs the complete request before the opaque A2A signal can
advertise a same-origin preparation endpoint in the extension parameters:

```ts
const handler = createAgentExchangeA2aHandler({
  agentCard,
  authorize,
  authorizeWrite: authorizeExecution,
  execute,
  preparationEndpoint: "https://recipient.example/agent-exchange/requests",
  taskStore,
});
```

`connectAgentExchangeA2a()` discovers that endpoint. The first approved `send(request)` posts
the complete request there and verifies that the response contains the exact
derived opaque reference before sending anything on A2A. Preparation and A2A
credentials remain separate:

```ts
const client = await connectAgentExchangeA2a({
  allowedOrigins: ["https://recipient.example"],
  scope: verifiedScope,
  authorizeWrite: authorizeDelivery,
  authorizePreparation,
  preparationEndpoint: "https://recipient.example/agent-exchange/requests",
  headers: () => a2aAuthorizationHeaders(),
  origin: "https://recipient.example",
  preparationHeaders: () => preparationAuthorizationHeaders(),
});

const receipt = await client.send(request);
```

The preparation endpoint uses
`application/vnd.absolutejs.agent-exchange-preparation+json`, accepts
`{ request }`, and returns `{ reference }`. It must authenticate the delegated
caller, validate and durably protect the request, reject replay, and return
`Cache-Control: no-store`. The adapter rejects cross-origin preparation URLs,
redirects, response media-type substitution, extra response fields, and any
reference that differs from the request.

Hosts with an existing trusted preparation channel can instead supply a
`prepare(request, context)` callback. Omitting both an advertised endpoint and a
callback retains out-of-band preparation mode.

The adapter intentionally does not transmit signed mandates, OAuth tokens,
mailbox credentials, encrypted envelopes, account references, or verification
codes through A2A. See the
[extension specification](https://github.com/absolutejs/agent-exchange/blob/main/extensions/a2a/v1.md).

This is an experimental 0.x package and has not been independently audited.

## Migrating to 0.4

Install A2A 0.5 and migrate existing task owners before accepting traffic.
Return verified tenantId and callerId with each authorization. Supply a durable
Reliability ledger and a separate grant per preparation, outgoing delivery and
inbound execution. Bind tenant and account to the verified scope. Use stable
business keys for each distinct step of an exchange and independent authorization
IDs. Preserve the original exchange ID and payload for retries. Handle an unknown
outcome through audited review before permitting a new attempt.

Pin the full preparationEndpoint in addition to allowedOrigins for HTTP
preparation. The approval receives the exact destination, opaque reference and
SHA-256 digest of the serialized request envelope. Verify those against trusted
intent. Custom prepare callbacks require authorizePreparation too and omit the
endpoint. Forward the supplied idempotencyKey and honor the execution signal.
Only the digest is saved as the preparation result. Keep the protected request
in host storage, and ensure all remote endpoints enforce their own grants.
