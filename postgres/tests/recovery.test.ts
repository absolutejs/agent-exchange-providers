import { expect, test } from "bun:test";
import { SQL } from "bun";
import {
  createPostgresToolLedger,
  TOOL_LEDGER_SCHEMA_SQL,
  type TransactionRunner,
} from "@absolutejs/reliability";
import {
  createExchangeDispatch,
  type AgentExchangeRequest,
} from "@absolutejs/agent-exchange";
const url = process.env.AGENT_EXCHANGE_TEST_DATABASE_URL;
test.skipIf(!url)(
  "durable Exchange execution survives contention, restart, lost completion and audited recovery",
  async () => {
    const schema = "delivery_" + crypto.randomUUID().replaceAll("-", "");
    const admin = new SQL(url!, { max: 1 });
    const db = new SQL(url!, { max: 4 });
    try {
      await admin.unsafe("CREATE SCHEMA " + schema);
      await admin.unsafe("SET search_path TO " + schema);
      await admin.unsafe(TOOL_LEDGER_SCHEMA_SQL);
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
      const saved = new Map<string, string>();
      let fail = false,
        dispatches = 0;
      const make = () =>
        createPostgresToolLedger<string>({
          tenant: "tenant",
          account: "caller",
          runner,
          results: {
            save: async (k, value) => {
              if (fail) throw Error("lost");
              saved.set(k, value);
            },
            load: async (k) => saved.get(k)!,
          },
        });
      const submit = (id: string, authorizationId: string, nonce = "n") => {
        const prepared = { ...request, exchangeId: id, nonce };
        const grant = {
          prepared,
          authorizationId,
          expiresAt: request.expiresAt,
        };
        return createExchangeDispatch<string>(
          {
            guard: {
              tenantId: "tenant",
              callerId: "caller",
              authorize: async () => grant,
              projectReference: "omit",
            },
            ledger: make(),
          },
          "receiver",
        )(prepared, grant, async () => "receipt-" + ++dispatches);
      };
      await Promise.allSettled([submit("once", "a"), submit("once", "a")]);
      expect(dispatches).toBe(1);
      expect(await submit("once", "a")).toBe("receipt-1");
      await expect(submit("once", "a", "other")).rejects.toThrow();
      for (const decision of ["confirm", "no-effect"] as const) {
        fail = true;
        await expect(submit(decision, decision)).rejects.toThrow();
        fail = false;
        const before = dispatches;
        await expect(submit(decision, decision)).rejects.toThrow();
        expect(dispatches).toBe(before);
        const [pending] = await make().pending();
        expect(pending).toBeDefined();
        const review = {
          businessKey: pending!.event.eventId,
          reviewId: pending!.reviewId,
          actor: "reviewer",
          reason: "checked",
          evidence: "provider-lookup",
        };
        if (decision === "confirm") {
          await make().resolve({ ...review, decision, result: "verified" });
          expect(await submit(decision, decision)).toBe("verified");
          expect(dispatches).toBe(before);
        } else {
          await make().resolve({ ...review, decision });
          await expect(submit(decision, decision)).rejects.toThrow();
          expect(dispatches).toBe(before);
          await submit(decision, "fresh");
          expect(dispatches).toBe(before + 1);
        }
      }
    } finally {
      await db.close();
      await admin.unsafe("DROP SCHEMA IF EXISTS " + schema + " CASCADE");
      await admin.close();
    }
  },
  30000,
);
