import {
  clearAgentExchangeHealthLog,
  createAgentExchangeHealthChecks,
  type AgentExchangeHealthCheckName,
} from "@absolutejs/agent-exchange/health";
import { beforeEach, expect, test } from "bun:test";
import {
  agentExchangeMandateApprovalChallenge,
  type AgentExchangeRequest,
  type AgentExchangeStandingMandateDraft,
} from "@absolutejs/agent-exchange";
import type {
  WebAuthnAdapter,
  WebAuthnCredential,
  WebAuthnCredentialStore,
} from "@absolutejs/auth";
import {
  createWebAuthnAgentExchangeApprovalProvider,
  createWebAuthnAgentExchangeMandateApprovalProvider,
} from "../src";

beforeEach(() => clearAgentExchangeHealthLog());

const run = (name: AgentExchangeHealthCheckName) => {
  const check = createAgentExchangeHealthChecks({ graceMs: 0 }).find(
    (candidate) => candidate.name === name,
  );
  if (!check) throw new Error(name);
  return check.check();
};

const request = {
  actionId: "act_1",
  assurance: {
    approval: "webauthn-verifier-bound",
    credential: "sender-constrained",
    execution: "purpose-bound",
  },
  createdAt: 1,
  exchangeId: "ex_1",
  expiresAt: 10_000,
  maximumUses: 1,
  nonce: "nonce_1",
  processingMode: "tool-confined",
  purpose: "Redeem an exact authorization grant",
  recipient: {
    agentId: "recipient",
    authority: "https://recipient.example",
    subject: "user-1",
  },
  requester: {
    agentId: "requester",
    authority: "https://app.example.com",
    subject: "user-1",
  },
  resource: {
    accountRef: "account-1",
    operation: "authorize",
    origin: "https://api.example.com",
    provider: "example",
  },
  risk: "authentication",
  secretKind: "oauth-authorization-grant",
} as const satisfies AgentExchangeRequest;

const credential: WebAuthnCredential = {
  counter: 4,
  createdAt: 1,
  credentialId: "credential-1",
  publicKey: "public-key",
  userId: "user-1",
};

const mandateDraft: AgentExchangeStandingMandateDraft = {
  audience: {
    agentId: "mailbox-agent",
    authority: "https://recipient.example",
    subject: "user-1",
  },
  expiresAt: 10_000,
  grants: [
    {
      accountRef: "mailbox-1",
      operation: "verification.submit",
      origin: "https://accounts.example",
      provider: "gmail",
      purpose: "Complete sign-in",
      risk: "authentication",
      secretKind: "email-one-time-code",
    },
  ],
  issuer: { authority: "https://app.example.com", subject: "user-1" },
  mandateId: "mandate-1",
  maximumUses: 5,
  notBefore: 500,
  requester: {
    agentId: "requester-agent",
    authority: "https://requester.example",
    subject: "requester-owner",
  },
};

const storeWith = (
  overrides: Partial<WebAuthnCredentialStore> = {},
): WebAuthnCredentialStore => ({
  getCredential: async () => credential,
  listCredentialsByUser: async () => [credential],
  removeCredential: async () => {},
  saveCredential: async () => {},
  ...overrides,
});

const adapterWith = (answer: {
  newCounter?: number;
  verified: boolean;
}): WebAuthnAdapter => ({
  createAuthenticationOptions: async (input) => ({
    challenge: input.challenge ?? "wrong",
    options: {},
  }),
  createRegistrationOptions: async () => ({ challenge: "x", options: {} }),
  verifyAuthentication: async () => answer,
  verifyRegistration: async () => ({ verified: false }),
});

const exchangeProvider = (
  adapter: WebAuthnAdapter,
  credentialStore = storeWith(),
) =>
  createWebAuthnAgentExchangeApprovalProvider({
    adapter,
    credentialStore,
    origin: "https://app.example.com",
    resolveUserId: ({ subject }) => subject,
    rpId: "example.com",
  });

const verifyInput = {
  challenge: "digest-challenge",
  request,
  response: { id: "credential-1" },
  subject: "user-1",
  verifierOrigin: "https://app.example.com",
};

test("a counter that went backwards is refused and recorded", async () => {
  const provider = exchangeProvider(
    adapterWith({ newCounter: 2, verified: true }),
  );
  await expect(provider.verify(verifyInput)).rejects.toThrow(
    "WebAuthn approval failed",
  );
  expect(await run("agent_exchange_approval")).toMatchObject({
    observed: { failing: ["counter"] },
    status: "warn",
  });
});

test("a credential store that can't be reached is blamed on the store", async () => {
  const provider = exchangeProvider(
    adapterWith({ newCounter: 5, verified: true }),
    storeWith({
      listCredentialsByUser: async () => {
        throw Object.assign(new Error("connect ECONNREFUSED"), {
          code: "ECONNREFUSED",
        });
      },
    }),
  );
  await expect(provider.verify(verifyInput)).rejects.toThrow();
  expect(await run("agent_exchange_approval")).toMatchObject({
    observed: {
      failing: expect.arrayContaining([
        "credential-store.listCredentialsByUser",
      ]),
    },
  });
});

test("the mandate provider records itself; a failed passkey is an answer", async () => {
  const challenge = await agentExchangeMandateApprovalChallenge(mandateDraft);
  const provider = createWebAuthnAgentExchangeMandateApprovalProvider({
    adapter: adapterWith({ verified: false }),
    credentialStore: storeWith(),
    origin: "https://app.example.com",
    resolveUserId: ({ subject }) => subject,
    rpId: "example.com",
  });
  await provider.begin({
    challenge,
    draft: mandateDraft,
    subject: "user-1",
    verifierOrigin: "https://app.example.com",
  });
  await expect(
    provider.verify({
      challenge,
      draft: mandateDraft,
      response: { id: "credential-1" },
      subject: "user-1",
      verifierOrigin: "https://app.example.com",
    }),
  ).rejects.toThrow();
  expect(await run("agent_exchange_approval")).toMatchObject({
    observed: { failures: 0, successes: expect.any(Number) },
    status: "pass",
  });
  expect((await run("agent_exchange_approval")).observed).not.toMatchObject({
    successes: 0,
  });
});
