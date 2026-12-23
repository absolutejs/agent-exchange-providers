# `@absolutejs/agent-exchange-secure-messaging`

An interchangeable Agent Exchange transport over authenticated AbsoluteJS
secure messaging. It carries the complete request, the already protected Agent
Exchange envelope, and a standing-mandate JWS inside a `strict-e2ee` conversation.
Only a redacted receipt returns.

Protocol contract 2 binds the original request expiry into the authenticated
receipt and durable record. It is intentionally incompatible with contract 1.

```ts
const receipts = createMemoryAgentExchangeSecureMessagingReceiptStore();

const transport = createAgentExchangeSecureMessagingTransport({
  client: requesterMessaging,
  receipts,
  resolveRoute: (request) => ({
    conversationId: conversationFor(request.recipient),
    recipientDeviceId: request.recipient.deviceId!,
  }),
  resolveSignedMandate: (request) => mandates.get(request.mandateId!),
});

const handler = createAgentExchangeSecureMessagingHandler({
  ledger,
  authorize,
  authorizeRequest: ({ delivery, signedMandate }) =>
    mandateAuthority.authorize({
      expectedIssuer: owner,
      request: delivery.request,
      signedMandate,
    }),
  localDeviceId: "recipient-device",
  receipts,
  receiver,
});

await recipientMessaging.receiveAndHandle(handler);
await requesterMessaging.receiveAndHandle(handler);
```

Both request and receipt purposes are fixed authenticated MLS metadata. The
adapter requires `request.requester.deviceId` and `request.recipient.deviceId`,
checks them against the authenticated sending and local devices, validates a
strict no-extension wire format, and bounds every identifier, JWS, envelope, and
frame lifetime.

`createMemoryAgentExchangeSecureMessagingReceiptStore()` is for examples and
tests. Production deployments should use
`@absolutejs/agent-exchange-secure-messaging-stores`. The store contract carries
the authenticated request expiry and an explicit current time so backends can
reject expired writes, hide expired reads, and expire durable records.

The recipient must use `receiveAndHandle()`, not ordinary `receive()`. This
atomically queues the encrypted receipt with the inbound replay receipt and
advanced MLS state before acknowledging delivery. Deterministic sinks must use
the exchange ID as their downstream idempotency key so a crash immediately
before that commit remains safe.

Licensed under Apache-2.0.

## Health

The transport and handler record into `agent_exchange_messaging` (from
`@absolutejs/agent-exchange/health`): the receipt store (`receipts.get`,
`receipts.save`), route resolution and sends. A send that takes longer than
`sendTimeoutMs` (default 30 s, never past the exchange's expiry) is a timeout.
A receipt or route that can't belong to the exchange is invalid, and no
receipt before expiry reaches `agent_exchange_delivery` as a timeout.

## Migration to 0.3.0

Upgrade both ends together to wire contract 3. Drain v2 messages and quarantine old receipts. Supply authorizeReceipt to check the conversation and sender credential against the independently prepared request and both devices. Require a protected store and live consent. The synthetic mode is only for offline tests. See the Agent Exchange 0.8 migration guide for review and recovery.

## Secure Messaging 0.8 migration

Upgrade the Exchange messaging adapter and stores together. Construct one write handler per receiving device with a protected, durable reply ledger and a live authorize callback for the verified tenant, device, sender and exact frame. Pass the returned object to receiveAndHandle. Keep request and receipt authorization, device-bound receipt storage and Exchange execution claims in place. Reconcile old pending deliveries before cutover. Review ambiguous outcomes against the receiver before confirming exact replies or establishing no effect and issuing fresh approval.

## Secure Messaging 0.9

Before switching clients, stop older writers and reconcile outstanding frames offline. Preserve the dispatch journal, review history and exact outbox IDs across upgrades and conversation removal. Isolate durable storage per tenant and device. Use live authorization, verified rejoin and privileged review callbacks. Recover a claim only after confirming the former worker has stopped and all pending writes have drained.

## Secure Messaging 0.10

Stop old clients and reconcile outstanding frames and package claims offline. Preserve the dispatch journal. Verify enrollment for each current device and use fresh packages. Require exact device and enrollment revisions for invitations and replacement. Configure a shared durable directory independently of per-device conversation storage. Block application traffic until revoked members have been removed or replaced. See the Secure Messaging 0.10 migration guide.

## Secure Messaging 0.11

Keep the transactional enrollment and recovery store outside the conversation restore domain. Stop legacy writers and follow the core offline adoption guide. Verify authority continuity against independent evidence before allowing access. If history cannot be reconciled, retire the old scope and require fresh enrollment and invitations.
