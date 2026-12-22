import { expect, test } from "bun:test";
import type { AgentExchangeRequest } from "@absolutejs/agent-exchange";
import {
  createBrowserVerificationDestination,
  type VerificationPage,
} from "../src";

const request = (): AgentExchangeRequest => ({
  actionId: "action",
  assurance: {
    approval: "standing-mandate",
    credential: "token-confined-broker",
    execution: "purpose-bound",
  },
  createdAt: Date.now(),
  exchangeId: "exchange",
  expiresAt: Date.now() + 60000,
  maximumUses: 1,
  nonce: "nonce",
  processingMode: "tool-confined",
  purpose: "Login",
  recipient: {
    agentId: "owner-agent",
    authority: "https://app.example",
    subject: "owner",
  },
  requester: {
    agentId: "requester-agent",
    authority: "https://app.example",
    subject: "requester",
  },
  resource: {
    accountRef: "mailbox",
    challengeId: "challenge",
    operation: "login",
    origin: "https://service.example",
    provider: "gmail",
  },
  risk: "authentication",
  secretKind: "email-one-time-code",
});
const profile = {
  id: "fixture",
  origin: "https://service.example",
  operation: "login",
  pathnames: ["/verify"],
  formActionPathnames: ["/verify"],
  formSelector: "form",
  codeSelector: "input[name=code]",
  submitSelector: "button[type=submit]",
};

const pageWith = (submit: () => Promise<unknown>): VerificationPage => ({
  evaluate: async (_, arg: unknown) => {
    const input = arg as { code?: string };
    return (input.code ? await submit() : "snapshot") as never;
  },
  mainFrame: () => ({}),
  off: () => undefined,
  on: () => undefined,
});

const exchange = request();

const destination = (
  page: VerificationPage,
  verifySuccess: () => Promise<boolean> = async () => true,
  bound: AgentExchangeRequest = exchange,
) =>
  createBrowserVerificationDestination({
    assertAuthorized: async () => {},
    page,
    profile,
    request: bound,
    tenantId: "one",
    verifySuccess,
  });

const submitTo = async (
  target: Awaited<ReturnType<typeof destination>>,
  bound: AgentExchangeRequest = exchange,
) =>
  target
    .submit({
      plaintext: new TextEncoder().encode("123456"),
      request: bound,
      tenantId: "one",
    })
    .catch((error: unknown) => error);

test("a site that doesn't accept the code says rejected", async () => {
  const error = await submitTo(
    await destination(
      pageWith(async () => "ok"),
      async () => false,
    ),
  );
  expect(error).toMatchObject({
    agentExchangeFailure: "rejected",
    message: "Browser verification failed",
  });
});

test("a browser that went away says down", async () => {
  const error = await submitTo(
    await destination(
      pageWith(async () => {
        throw new Error("Target page, context or browser has been closed");
      }),
    ),
  );
  expect(error).toMatchObject({ agentExchangeFailure: "down" });
});

test("a renderer that hangs times out instead of hanging the exchange", async () => {
  // An exchange expiring in 300 ms caps the step below its usual 10 s.
  const expiring = { ...request(), expiresAt: Date.now() + 300 };
  const target = await destination(
    pageWith(async () => "ok"),
    () => new Promise<boolean>(() => undefined),
    expiring,
  );
  const started = Date.now();
  const error = await submitTo(target, expiring);
  expect(error).toMatchObject({ agentExchangeFailure: "timeout" });
  expect(Date.now() - started).toBeLessThan(2_000);
});
