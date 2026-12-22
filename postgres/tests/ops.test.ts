import { expect, test } from "bun:test";
import { SQL } from "bun";
import type { TransactionRunner } from "@absolutejs/reliability";
import {
  exchangeRequestDigest,
  authorizeExchange,
  createExchangeDispatch,
  type AgentExchangeRequest,
} from "@absolutejs/agent-exchange";
import {
  createWebCryptoExchangeCodec,
  createPostgresExchangeOperations,
  EXCHANGE_OPERATIONS_SQL,
  AGENT_EXCHANGE_POSTGRES_MIGRATION,
} from "../src";

const key = () =>
  crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
test("protected Exchange records bind key version and context across rotation", async () => {
  const a = await key(),
    b = await key();
  const make = (
    activeKeyId: string,
    keys = new Map([
      ["a", a],
      ["b", b],
    ]),
  ) => createWebCryptoExchangeCodec({ activeKeyId, keys });
  const old = await make("a").seal("private", "tenant");
  expect(old).not.toContain("private");
  const rotated = make("b");
  expect(await rotated.open(old, "tenant")).toBe("private");
  expect(await rotated.seal("private", "tenant")).not.toEqual(old);
  await expect(rotated.open(old, "different")).rejects.toThrow();
  await expect(
    rotated.open(old.replace(".a.", ".b."), "tenant"),
  ).rejects.toThrow();
  await expect(
    make("b", new Map([["b", b]])).open(old, "tenant"),
  ).rejects.toThrow();
  await expect(rotated.open("plaintext", "tenant")).rejects.toThrow();
  expect(() => make("missing")).toThrow();
});
const url = process.env.AGENT_EXCHANGE_TEST_DATABASE_URL;
test.skipIf(!url)(
  "host authorization, revocation during callback, restart, migration and isolation",
  async () => {
    const schema = "delivery_" + crypto.randomUUID().replaceAll("-", "");
    const admin = new SQL(url!, { max: 1 });
    const db = new SQL(url!, { max: 4 });
    try {
      await admin.unsafe("CREATE SCHEMA " + schema);
      await admin.unsafe("SET search_path TO " + schema);
      await admin.unsafe(AGENT_EXCHANGE_POSTGRES_MIGRATION);
      await admin.unsafe(EXCHANGE_OPERATIONS_SQL);
      await admin.unsafe(EXCHANGE_OPERATIONS_SQL);
      const runner: TransactionRunner = {
        transaction: async <T>(
          fn: Parameters<TransactionRunner["transaction"]>[0],
        ) =>
          (await db.begin(async (tx) => {
            await tx.unsafe("SET LOCAL search_path TO " + schema);
            return await fn({
              query: async (text, values = []) => {
                const rows = await tx.unsafe(text, [...values]);
                return { rows: [...rows], rowCount: rows.count };
              },
            });
          })) as T,
      };
      const request: AgentExchangeRequest = {
        actionId: "action",
        exchangeId: "once",
        createdAt: Date.now(),
        expiresAt: Date.now() + 60000,
        nonce: "n",
        purpose: "verify",
        secretKind: "email-one-time-code",
        resource: {
          provider: "test",
          accountRef: "account",
          operation: "verify",
          origin: "https://example.test",
        },
        risk: "authentication",
        assurance: {
          approval: "policy",
          credential: "bearer",
          execution: "purpose-bound",
        },
        maximumUses: 1,
        processingMode: "tool-confined",
        requester: {
          agentId: "a",
          authority: "https://a.example",
          subject: "u",
        },
        recipient: {
          agentId: "b",
          authority: "https://b.example",
          subject: "v",
        },
      };
      const codec = createWebCryptoExchangeCodec({
        activeKeyId: "k",
        keys: new Map([["k", await key()]]),
      });
      const scope = { tenantId: "tenant", callerId: "caller" };
      let mismatch = false,
        delay = false;
      const make = () =>
        createPostgresExchangeOperations<string>({
          ...scope,
          runner,
          codec,
          authorize: async ({ action }) => {
            if (delay && action === "sink")
              await make().revoke("once", "grant", "verified withdrawal");
            return {
              ...scope,
              tenantId: mismatch ? "other" : "tenant",
              allowed: true,
              actorId: "admin",
            };
          },
        });
      const ops = make();
      const issue = {
        prepared: request,
        authorizationId: "grant",
        expiresAt: request.expiresAt,
        steps: ["sink", "receive"] as const,
      };
      mismatch = true;
      await expect(ops.issue(issue)).rejects.toThrow();
      mismatch = false;
      const race = await Promise.allSettled([
        ops.issue(issue),
        make().issue(issue),
      ]);
      expect(race.filter((x) => x.status === "fulfilled")).toHaveLength(1);
      const guard = make().guard;
      await expect(
        authorizeExchange(guard, request, "transport", Date.now),
      ).rejects.toThrow();
      await expect(
        authorizeExchange(
          guard,
          { ...request, purpose: "changed" },
          "sink",
          Date.now,
        ),
      ).rejects.toThrow();
      const grant = await authorizeExchange(
        guard,
        request,
        "receive",
        Date.now,
      );
      let calls = 0;
      const dispatch = () =>
        createExchangeDispatch<string>(make(), "receiver")(
          request,
          grant,
          async () => {
            calls++;
            return "protected-result";
          },
        );
      expect(await dispatch()).toBe("protected-result");
      expect(await dispatch()).toBe("protected-result");
      expect(calls).toBe(1);
      expect(
        JSON.stringify(
          await admin.unsafe("SELECT sealed FROM absolute_exchange_objects"),
        ),
      ).not.toContain("protected-result");
      delay = true;
      await expect(
        authorizeExchange(guard, request, "sink", Date.now),
      ).rejects.toThrow();
      await expect(
        authorizeExchange(guard, request, "receive", Date.now),
      ).rejects.toThrow();
      await expect(
        ops.issue({ ...issue, authorizationId: "replacement" }),
      ).rejects.toThrow();
      const old = {
        ...request,
        requester: { ...request.requester, deviceId: "dev-a" },
        recipient: { ...request.recipient, deviceId: "dev-b" },
        exchangeId: "history",
      };
      const receipt = {
        requestDigest: await exchangeRequestDigest(old),
        assurance: old.assurance,
        exchangeId: old.exchangeId,
        maximumUses: 1,
        modelObservedSecret: false,
        processingMode: "tool-confined",
        status: "submitted",
        completedAt: old.createdAt,
        consentId: "consent",
      } as const;
      await admin.unsafe(
        "INSERT INTO absolute_agent_exchange_requests VALUES ('tenant','history','action',$1,$2::text::jsonb)",
        [old.expiresAt, JSON.stringify(old)],
      );
      await admin.unsafe(
        "INSERT INTO absolute_agent_exchange_receipts VALUES ('tenant','history',$1::text::jsonb)",
        [JSON.stringify(receipt)],
      );
      await admin.unsafe(
        "INSERT INTO absolute_agent_exchange_broker_claims VALUES ('tenant','missing','provider',1,'claimed'),('other','other','provider',1,'claimed')",
      );
      const items = await ops.inventory();
      expect(items.map((x) => x.exchange_id)).toEqual(["history", "missing"]);
      expect(JSON.stringify(items)).not.toContain("consent");
      expect(await ops.inventory("history", 1)).toHaveLength(1);
      const review = {
        decision: "archive",
        receipt,
        requesterDeviceId: "dev-a",
        recipientDeviceId: "dev-b",
        exchangeId: "history",
        revision: String(items[0]!.revision),
        reason: "verified",
        evidence: "lookup",
      } as const;
      await expect(
        ops.migrate({ ...review, recipientDeviceId: "wrong" }),
      ).rejects.toThrow();
      await expect(
        ops.migrate({ ...review, revision: "f".repeat(64) }),
      ).rejects.toThrow();
      await ops.migrate(review);
      expect(await make().inspect("history")).toEqual(review);
      await expect(ops.migrate(review)).rejects.toThrow();
      await expect(
        ops.issue({ ...issue, authorizationId: "new", prepared: old }),
      ).rejects.toThrow();
      const missing = {
        exchangeId: "missing",
        revision: String(items[1]!.revision),
      };
      await expect(ops.migrate({ ...review, ...missing })).rejects.toThrow();
      await ops.migrate({
        ...missing,
        decision: "quarantine",
        reason: "unknown",
        evidence: "case",
      });
      expect((await ops.inspect("missing")).decision).toBe("quarantine");
      mismatch = true;
      await expect(ops.inventory()).rejects.toThrow();
      await expect(ops.pending()).rejects.toThrow();
      expect(calls).toBe(1);
    } finally {
      await db.close();
      await admin.unsafe("DROP SCHEMA IF EXISTS " + schema + " CASCADE");
      await admin.close();
    }
  },
  30000,
);
