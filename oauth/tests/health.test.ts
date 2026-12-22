import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import type { AgentExchangeRequest } from "@absolutejs/agent-exchange";
import {
  clearAgentExchangeHealthLog,
  createAgentExchangeHealthChecks,
} from "@absolutejs/agent-exchange/health";
import {
  createHardenedOAuthAuthorizationClient,
  redeemOAuthGrant,
  type HardenedOAuthProfile,
} from "../src";

const profile: HardenedOAuthProfile = {
  authorizationDetails: {
    actions: ["read"],
    identifier: "inbox-code",
    locations: ["https://api.example.com/messages"],
    type: "absolute_agent_action",
  },
  authorizationEndpoint: "https://issuer.example/authorize",
  clientId: "agent-client",
  issuer: "https://issuer.example",
  pushedAuthorizationRequestEndpoint: "https://issuer.example/par",
  redirectUri: "https://app.example.com/oauth/callback",
  resource: "https://api.example.com/messages",
  scopes: ["messages.read"],
  tokenEndpoint: "https://issuer.example/token",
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
  expiresAt: 20_000,
  maximumUses: 1,
  nonce: "nonce_1",
  processingMode: "tool-confined",
  purpose: "Read the requested mailbox message",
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
    accountRef: "mailbox",
    operation: "read",
    origin: "https://api.example.com",
    provider: "mail",
  },
  risk: "authentication",
  secretKind: "oauth-authorization-grant",
} as const satisfies AgentExchangeRequest;

const check = async () => {
  const found = createAgentExchangeHealthChecks({ graceMs: 0 }).find(
    (entry) => entry.name === "agent_exchange_oauth",
  );
  if (!found) throw new Error("no oauth check");
  return found.check();
};

const grant = {
  code: "code",
  codeVerifier: "a".repeat(43),
  exchangeId: "ex_1",
  expiresAt: 10_000,
  issuer: profile.issuer,
};

const redeem = (fetch: (url: string, init: RequestInit) => Promise<Response>) =>
  redeemOAuthGrant({
    dpop: { createProof: async () => "signed-proof" },
    execute: async ({ accessToken }) => accessToken,
    fetch,
    grant,
    now: () => 2_000,
    profile,
    request,
  });

const token = () =>
  Response.json({
    access_token: "bound-token",
    expires_in: 300,
    token_type: "DPoP",
  });

beforeEach(() => clearAgentExchangeHealthLog());
afterEach(() => clearAgentExchangeHealthLog());

describe("OAuth health", () => {
  test("a DPoP nonce challenge isn't a failure", async () => {
    let calls = 0;
    await redeem(async () => {
      calls += 1;
      return calls === 1
        ? Response.json(
            { error: "use_dpop_nonce" },
            { headers: { "dpop-nonce": "n-1" }, status: 400 },
          )
        : token();
    });
    expect(await check()).toMatchObject({
      observed: { failures: 0 },
      status: "pass",
    });
  });

  test("a refused client fails at once, even with a 400", async () => {
    await expect(
      redeem(async () =>
        Response.json({ error: "invalid_client" }, { status: 400 }),
      ),
    ).rejects.toThrow();
    expect(await check()).toMatchObject({
      message: "The OAuth handoff failed: it refuses the app's credentials",
      status: "fail",
    });
  });

  test("refused DPoP proofs fail at once: a lost key leaves every bound token unusable", async () => {
    await expect(
      redeem(async () =>
        Response.json({ error: "invalid_dpop_proof" }, { status: 400 }),
      ),
    ).rejects.toThrow();
    expect(await check()).toMatchObject({
      message: "The OAuth handoff failed: it refuses the app's credentials",
      status: "fail",
    });
  });

  test("one stale code is quiet", async () => {
    await expect(
      redeem(async () =>
        Response.json({ error: "invalid_grant" }, { status: 400 }),
      ),
    ).rejects.toThrow();
    expect((await check()).status).toBe("pass");
  });

  test("an unreachable PAR endpoint and a failing session store count", async () => {
    const client = createHardenedOAuthAuthorizationClient({
      fetch: async () => {
        throw new TypeError("fetch failed");
      },
      now: () => 2_000,
      profile,
      sessionStore: Object.freeze({
        consume: async () => {
          throw new Error("connection refused");
        },
        save: async () => true,
      }),
    });
    await expect(client.begin(request)).rejects.toThrow();
    await expect(
      client.complete({
        code: "c",
        iss: profile.issuer,
        state: "s".repeat(43),
      }),
    ).rejects.toThrow();
    expect(await check()).toMatchObject({
      observed: { failures: 2 },
      status: "warn",
    });
  });
});
