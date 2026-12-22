import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import type { AgentExchangeRequest } from "@absolutejs/agent-exchange";
import {
  clearAgentExchangeHealthLog,
  createAgentExchangeHealthChecks,
} from "@absolutejs/agent-exchange/health";
import {
  createMemoryTokenConfinedBrokerStore,
  createTokenConfinedBroker,
} from "../src";

const request = (exchangeId = "xchg_1"): AgentExchangeRequest => ({
  actionId: "act_1",
  assurance: {
    approval: "webauthn-verifier-bound",
    credential: "token-confined-broker",
    execution: "purpose-bound",
  },
  createdAt: 1_000,
  exchangeId,
  expiresAt: 20_000,
  maximumUses: 1,
  nonce: "nonce_1",
  processingMode: "tool-confined",
  purpose: "Submit one verification challenge",
  recipient: {
    agentId: "recipient",
    authority: "https://broker.absolutejs.com",
    subject: "user-1",
  },
  requester: {
    agentId: "requester",
    authority: "https://app.example",
    subject: "user-1",
  },
  resource: {
    accountRef: "mailbox-1",
    operation: "verification.submit",
    origin: "https://accounts.example",
    provider: "google",
  },
  risk: "authentication",
  secretKind: "email-one-time-code",
});

const check = async (name: string) => {
  const found = createAgentExchangeHealthChecks({ graceMs: 0 }).find(
    (entry) => entry.name === name,
  );
  if (!found) throw new Error(`no check ${name}`);
  return found.check();
};

const broker = (
  overrides: Partial<
    Omit<Parameters<typeof createTokenConfinedBroker>[0], "guard" | "ledger">
  > = {},
) =>
  createTokenConfinedBroker({
    guard: "synthetic",
    credentials: {
      resolve: async () => ({ accessToken: "bearer", expiresAt: 15_000 }),
    },
    now: () => 2_000,
    providers: {
      google: {
        execute: async () => ({ reference: "ref-1", status: "submitted" }),
      },
    },
    store: createMemoryTokenConfinedBrokerStore(),
    ...overrides,
  });

beforeEach(() => clearAgentExchangeHealthLog());
afterEach(() => clearAgentExchangeHealthLog());

describe("broker health", () => {
  test("a brokered operation records the store, resolver and provider", async () => {
    await broker().execute({ request: request(), tenantId: "tenant-1" });
    expect(await check("agent_exchange_broker")).toMatchObject({
      observed: { successes: 4 },
      status: "pass",
    });
  });

  test("an expired credential is recorded as expired and only warns", async () => {
    const expired = broker({
      credentials: {
        resolve: async () => ({ accessToken: "bearer", expiresAt: 1_000 }),
      },
    });
    await expect(
      expired.execute({ request: request(), tenantId: "tenant-1" }),
    ).rejects.toThrow();
    expect(await check("agent_exchange_broker")).toMatchObject({
      message:
        "The token broker failed 1 time in the last 15 min: the credentials it hands out have expired",
      status: "warn",
    });
  });

  test("a provider that echoes the token is a leak", async () => {
    const leaking = broker({
      providers: {
        google: {
          execute: async ({ accessToken }) => ({
            reference: accessToken,
            status: "submitted",
          }),
        },
      },
    });
    await expect(
      leaking.execute({ request: request(), tenantId: "tenant-1" }),
    ).rejects.toThrow();
    expect((await check("agent_exchange_leaks")).status).toBe("fail");
  });

  test("a failing store fails after three in a row", async () => {
    const store = createMemoryTokenConfinedBrokerStore();
    const failing = broker({
      store: {
        ...store,
        available: async () => {
          throw new Error("connection refused");
        },
      },
    });
    for (const id of ["a", "b", "c"])
      await expect(
        failing.execute({ request: request(id), tenantId: "tenant-1" }),
      ).rejects.toThrow();
    expect((await check("agent_exchange_broker")).status).toBe("fail");
  });

  test("works with a frozen store", async () => {
    await broker({
      store: Object.freeze(createMemoryTokenConfinedBrokerStore()),
    }).execute({ request: request(), tenantId: "tenant-1" });
    expect((await check("agent_exchange_broker")).status).toBe("pass");
  });
});
