import {
  agentExchangeContext,
  type AgentExchangeRequest,
} from "@absolutejs/agent-exchange";
import {
  clearAgentExchangeHealthLog,
  createAgentExchangeHealthChecks,
} from "@absolutejs/agent-exchange/health";
import { beforeEach, expect, test } from "bun:test";
import {
  createAgentExchangeSecureMessagingTransport,
  createMemoryAgentExchangeSecureMessagingReceiptStore,
  type AgentExchangeSecureMessagingTransportOptions,
} from "../src";

beforeEach(() => clearAgentExchangeHealthLog());

const messaging = () => {
  const check = createAgentExchangeHealthChecks({ graceMs: 0 }).find(
    (candidate) => candidate.name === "agent_exchange_messaging",
  );
  if (!check) throw new Error("no messaging check");
  return check.check();
};

const START = 1_800_000_000_000;
const recipientDeviceId = "recipient-device";

const request = (): AgentExchangeRequest => ({
  actionId: "action-1",
  assurance: {
    approval: "webauthn-verifier-bound",
    credential: "token-confined-broker",
    execution: "purpose-bound",
  },
  createdAt: START,
  exchangeId: "exchange-1",
  expiresAt: START + 60_000,
  maximumUses: 1,
  nonce: "nonce-1",
  processingMode: "tool-confined",
  purpose: "Submit the requested verification code",
  recipient: {
    agentId: "recipient-agent",
    authority: "https://recipient.example",
    deviceId: recipientDeviceId,
    subject: "recipient-user",
  },
  requester: {
    agentId: "requester-agent",
    authority: "https://requester.example",
    deviceId: "requester-device",
    subject: "requester-user",
  },
  resource: {
    accountRef: "mailbox-1",
    challengeId: "challenge-1",
    operation: "verification.submit",
    origin: "https://accounts.example.com",
    provider: "gmail",
  },
  risk: "authentication",
  secretKind: "email-one-time-code",
});

const deliver = async (
  overrides: Partial<AgentExchangeSecureMessagingTransportOptions>,
) => {
  let clock = START;
  const transport = createAgentExchangeSecureMessagingTransport({
    synthetic: true,
    client: {
      send: async (input) => ({
        delivery: "delivered" as const,
        id: input.id,
        securityEpoch: 1,
      }),
    },
    now: () => clock,
    receipts: createMemoryAgentExchangeSecureMessagingReceiptStore(),
    resolveRoute: () => ({
      conversationId: "conversation-1",
      recipientDeviceId,
    }),
    sleep: async (milliseconds) => {
      clock += milliseconds;
    },
    ...overrides,
  });
  const exchange = request();
  return transport
    .deliver({
      authenticatedContext: await agentExchangeContext(exchange),
      envelope: Uint8Array.of(7),
      recipientKeyId: "recipient-key-1",
      request: exchange,
    })
    .catch((error: unknown) => error);
};

test("a receipt store that can't be reached fails secure messaging", async () => {
  const receipts = createMemoryAgentExchangeSecureMessagingReceiptStore();
  await deliver({
    receipts: {
      ...receipts,
      get: async () => {
        throw Object.assign(new Error("connect ECONNREFUSED"), {
          code: "ECONNREFUSED",
        });
      },
    },
  });
  expect(await messaging()).toMatchObject({
    message: expect.stringContaining("it can't be reached"),
    observed: { failing: ["receipts.get"] },
    status: "warn",
  });
});

test("a send that hangs times out and is recorded as a timeout", async () => {
  const error = await deliver({
    client: { send: () => new Promise<never>(() => undefined) },
    sendTimeoutMs: 20,
  });
  expect(error).toBeInstanceOf(Error);
  expect(await messaging()).toMatchObject({
    message: expect.stringContaining("doesn't answer in time"),
    observed: { failing: ["send"] },
  });
});

test("a route to another device is invalid, and no receipt before expiry is a timeout", async () => {
  await deliver({
    resolveRoute: () => ({
      conversationId: "conversation-1",
      recipientDeviceId: "someone-else",
    }),
  });
  expect(await messaging()).toMatchObject({
    observed: { failing: ["resolveRoute"] },
  });

  const expired = await deliver({});
  expect(expired).toMatchObject({
    cause: { agentExchangeFailure: "timeout", name: "TimeoutError" },
    code: "transport_failed",
  });
});
