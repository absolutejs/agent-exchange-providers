import { afterEach, beforeEach, expect, test } from "bun:test";
import {
  clearAgentExchangeHealthLog,
  createAgentExchangeHealthChecks,
} from "@absolutejs/agent-exchange/health";
import { createPostgresLocalDeliveryStore } from "../src/relay";

const check = async () => {
  const found = createAgentExchangeHealthChecks({ graceMs: 0 }).find(
    (entry) => entry.name === "agent_exchange_relay",
  );
  if (!found) throw new Error("no relay check");
  return found.check();
};

beforeEach(() => clearAgentExchangeHealthLog());
afterEach(() => clearAgentExchangeHealthLog());

test("relay store calls are recorded", async () => {
  const store = createPostgresLocalDeliveryStore({
    query: async <Row>() => ({ rows: [] as Row[] }),
  });
  await store.prune();
  expect(await check()).toMatchObject({
    observed: { successes: 1 },
    status: "pass",
  });
});

test("a database that refuses the app's credentials fails at once", async () => {
  const store = createPostgresLocalDeliveryStore({
    query: async () => {
      throw Object.assign(new Error("password authentication failed"), {
        code: "28P01",
      });
    },
  });
  await expect(store.prune()).rejects.toThrow();
  expect((await check()).status).toBe("fail");
});
