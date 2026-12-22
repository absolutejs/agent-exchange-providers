import type { AgentExchangeRequest } from "@absolutejs/agent-exchange";
import {
  clearAgentExchangeHealthLog,
  createAgentExchangeHealthChecks,
  type AgentExchangeHealthCheckName,
} from "@absolutejs/agent-exchange/health";
import { beforeEach, expect, test } from "bun:test";
import {
  createAgentExchangeDestinationRegistry,
  type AgentExchangeDestinationAdapter,
} from "../src";

beforeEach(() => clearAgentExchangeHealthLog());

const run = (name: AgentExchangeHealthCheckName) => {
  const check = createAgentExchangeHealthChecks({ graceMs: 0 }).find(
    (candidate) => candidate.name === name,
  );
  if (!check) throw new Error(name);
  return check.check();
};

const request = (): AgentExchangeRequest => ({
  actionId: "action-1",
  assurance: {
    approval: "webauthn-verifier-bound",
    credential: "token-confined-broker",
    execution: "purpose-bound",
  },
  createdAt: 1,
  exchangeId: "exchange-1",
  expiresAt: Date.now() + 60_000,
  maximumUses: 1,
  nonce: "nonce-1",
  processingMode: "tool-confined",
  purpose: "Submit the requested verification code",
  recipient: {
    agentId: "recipient-agent",
    authority: "https://recipient.example",
    subject: "recipient-user",
  },
  requester: {
    agentId: "requester-agent",
    authority: "https://requester.example",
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

const registryWith = (submit: AgentExchangeDestinationAdapter["submit"]) =>
  createAgentExchangeDestinationRegistry([
    {
      descriptor: {
        id: "accounts-example",
        operations: ["verification.submit"],
        origin: "https://accounts.example.com",
        secretKinds: ["email-one-time-code"],
      },
      submit,
    },
  ]);

const submit = (registry: ReturnType<typeof registryWith>) =>
  registry.submit({
    plaintext: new TextEncoder().encode("482193"),
    request: request(),
    tenantId: "tenant-1",
  });

test("an adapter's refused key reaches health through the cause; the message stays fixed", async () => {
  const registry = registryWith(() => {
    throw Object.assign(new Error("HTTP 401"), { status: 401 });
  });
  const error = await submit(registry).catch((caught: unknown) => caught);
  expect(error).toBeInstanceOf(Error);
  expect((error as Error).message).toBe(
    "Agent Exchange destination submission failed",
  );
  expect(await run("agent_exchange_sink")).toMatchObject({
    message: expect.stringContaining("refuses the app's credentials"),
    observed: { failing: ["destination:accounts-example"] },
    status: "fail",
  });
});

test("each adapter is judged by itself and a success counts", async () => {
  await submit(registryWith(() => ({ status: "submitted" })));
  expect(await run("agent_exchange_sink")).toMatchObject({
    observed: { successes: 1 },
    status: "pass",
  });
});

test("a result that reflects the secret fails the leak check at once", async () => {
  await expect(
    submit(
      registryWith(({ plaintext }) => ({
        reference: `ok-${new TextDecoder().decode(plaintext)}`,
        status: "submitted",
      })),
    ),
  ).rejects.toThrow("submission failed");
  expect((await run("agent_exchange_leaks")).status).toBe("fail");
});

test("an unusable answer is the adapter failing", async () => {
  await expect(
    submit(
      registryWith(
        () =>
          ({ status: "pending" }) as unknown as {
            status: "submitted";
          },
      ),
    ),
  ).rejects.toThrow("submission failed");
  expect(await run("agent_exchange_sink")).toMatchObject({
    message: expect.stringContaining("failed"),
    status: "warn",
  });
});
