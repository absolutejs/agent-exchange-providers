const protectedRows = new Map<string, string>();
const codec = {
  async seal(value: string, context: string) {
    const id = crypto.randomUUID();
    protectedRows.set(context + id, value);
    return id;
  },
  async open(id: string, context: string) {
    const value = protectedRows.get(context + id);
    if (!value) throw Error();
    return value;
  },
};
import {
  clearAgentExchangeHealthLog,
  createAgentExchangeHealthChecks,
  type AgentExchangeHealthCheckName,
} from "@absolutejs/agent-exchange/health";
import { beforeEach, expect, test } from "bun:test";
import { recordAgentExchangeFailure } from "@absolutejs/agent-exchange/health";
import {
  createPostgresAgentExchangeReceiptStore,
  createRedisAgentExchangeReceiptStore,
} from "../src";

beforeEach(() => clearAgentExchangeHealthLog());

const run = (name: AgentExchangeHealthCheckName) => {
  const check = createAgentExchangeHealthChecks({ graceMs: 0 }).find(
    (candidate) => candidate.name === name,
  );
  if (!check) throw new Error(name);
  return check.check();
};

test("a corrupt stored receipt says invalid, and cleanup runs are recorded", async () => {
  const redis = createRedisAgentExchangeReceiptStore({
    codec,
    client: { eval: async () => "saved", get: async () => "{bad" },
    tenantId: "tenant-a",
  });
  const error = await redis
    .get({ exchangeId: "exchange-1", now: 1 })
    .catch((caught: unknown) => caught);
  expect(error).toMatchObject({ agentExchangeFailure: "invalid" });
  recordAgentExchangeFailure("messaging", "receipts.get", error);
  expect((await run("agent_exchange_messaging")).message).toContain(
    "it returns values the exchange can't use",
  );

  const postgres = createPostgresAgentExchangeReceiptStore({
    codec,
    client: {
      query: async () => {
        throw Object.assign(new Error("relation missing"), { code: "42P01" });
      },
    },
    tenantId: "tenant-a",
  });
  await expect(postgres.deleteExpired({ now: 1 })).rejects.toThrow();
  expect(await run("agent_exchange_messaging")).toMatchObject({
    observed: { failing: expect.arrayContaining(["receipts.deleteExpired"]) },
    status: "fail",
  });
});
