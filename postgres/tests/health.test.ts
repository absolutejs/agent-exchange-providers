import {
  clearAgentExchangeHealthLog,
  createAgentExchangeHealthChecks,
  type AgentExchangeHealthCheckName,
} from "@absolutejs/agent-exchange/health";
import { beforeEach, expect, test } from "bun:test";
import { createPostgresAgentExchangeStores } from "../src";

beforeEach(() => clearAgentExchangeHealthLog());

const run = (name: AgentExchangeHealthCheckName) => {
  const check = createAgentExchangeHealthChecks({ graceMs: 0 }).find(
    (candidate) => candidate.name === name,
  );
  if (!check) throw new Error(name);
  return check.check();
};

test("stores called directly are recorded; a caller's mistake is not the database", async () => {
  const { replay, store } = createPostgresAgentExchangeStores({
    client: {
      query: async () => {
        throw Object.assign(new Error("Connection terminated"), {
          code: "57P01",
        });
      },
    },
    tenantId: "a",
  });
  await expect(store.getReceiptDigest("exchange-1")).rejects.toThrow();
  expect(await run("agent_exchange_store")).toMatchObject({
    observed: { failing: ["getReceiptDigest"] },
    status: "warn",
  });
  await expect(
    replay.consume({
      exchangeId: " ",
      expiresAt: Date.now() + 60_000,
      nonce: "n",
      now: Date.now(),
    }),
  ).rejects.toThrow("Invalid Agent Exchange identifier");
  expect((await run("agent_exchange_replay")).observed).toMatchObject({
    failures: 0,
  });
});

test("failing a claim that isn't there is recorded as a conflict", async () => {
  const { broker } = createPostgresAgentExchangeStores({
    client: { query: async () => ({ rowCount: 0, rows: [] }) },
    tenantId: "a",
  });
  await broker.fail({ exchangeId: "exchange-1", tenantId: "a" });
  expect(await run("agent_exchange_broker")).toMatchObject({
    observed: { failing: ["store.fail"] },
    status: "warn",
  });
});
