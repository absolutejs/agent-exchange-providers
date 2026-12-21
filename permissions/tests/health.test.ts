import { afterEach, beforeEach, expect, test } from "bun:test";
import {
  clearAgentExchangeHealthLog,
  createAgentExchangeHealthChecks,
} from "@absolutejs/agent-exchange/health";
import {
  createAgentExchangePermissionManager,
  type PermissionRecord,
  type PermissionStore,
  type ServiceProfile,
} from "../src";
import type { AgentExchangeStandingMandateAuthority } from "@absolutejs/agent-exchange";
const profile: ServiceProfile = {
  id: "test",
  revision: "1",
  adapterRevision: "1",
  label: "Test",
  allowAlways: true,
  grant: {
    origin: "https://service.example",
    operation: "verify",
    provider: "gmail",
    purpose: "Test",
    risk: "routine",
    secretKind: "email-one-time-code",
  },
};
const owner = { authority: "https://app.example", subject: "owner" },
  requester = {
    authority: "https://app.example",
    subject: "teammate",
    agentId: "a",
  },
  audience = { ...owner, agentId: "b" };
const input = {
  profileId: "test",
  issuer: owner,
  requester,
  audience,
  accountRef: "mailbox",
};
const approval = {
  credentialIdHash: "hash",
  method: "webauthn-verifier-bound" as const,
  rpId: "app.example",
  userVerified: true as const,
  verifiedAt: 1000,
  verifierOrigin: "https://app.example",
};
function fixture() {
  const records = new Map<string, PermissionRecord>();
  const revoked: string[] = [];
  let now = 1000;
  const store: PermissionStore = {
    async create(r) {
      records.set(r.id, structuredClone(r));
    },
    async get(id) {
      return records.get(id);
    },
    async list(o) {
      return [...records.values()].filter(
        (r) => r.draft.issuer.subject === o.subject,
      );
    },
    async findReusable(key, at) {
      return [...records.values()].find(
        (r) =>
          r.scopeKey === key &&
          r.mode === "always" &&
          r.state === "active" &&
          r.draft.expiresAt > at,
      );
    },
    async transition(id, o, from, state, signed) {
      const r = records.get(id);
      if (
        !r ||
        r.draft.issuer.subject !== o.subject ||
        r.draft.issuer.authority !== o.authority ||
        !from.includes(r.state)
      )
        return false;
      records.set(id, {
        ...r,
        state,
        signedMandate: signed ?? r.signedMandate,
      });
      return true;
    },
  };
  const authority = {
    async issue(d) {
      return {
        mandate: { ...d, version: 1 as const, issuedAt: now },
        signedMandate: { compactJws: "test-fixture" },
      };
    },
    async revoke({ mandateId }) {
      revoked.push(mandateId);
      return true;
    },
  } as AgentExchangeStandingMandateAuthority;
  const manager = createAgentExchangePermissionManager({
    profiles: [profile],
    store,
    authority,
    now: () => now,
  });
  return {
    manager,
    store,
    authority,
    revoked,
    advance() {
      now += 31 * 86400000;
    },
  };
}
const check = async () => {
  const found = createAgentExchangeHealthChecks({ graceMs: 0 }).find(
    (entry) => entry.name === "agent_exchange_permissions",
  );
  if (!found) throw new Error("no permissions check");
  return found.check();
};

beforeEach(() => clearAgentExchangeHealthLog());
afterEach(() => clearAgentExchangeHealthLog());

test("permission store calls are recorded, frozen store included", async () => {
  const f = fixture();
  const manager = createAgentExchangePermissionManager({
    profiles: [profile],
    store: Object.freeze({ ...f.store }),
    authority: f.authority,
    now: () => 1000,
  });
  const r = await manager.prepare({ ...input, mode: "always" });
  await manager.approve(r.id, owner, approval);
  expect(await check()).toMatchObject({ status: "pass" });
  expect((await check()).observed).toMatchObject({ failures: 0 });
});

test("a failing permission store fails after three in a row", async () => {
  const f = fixture();
  const manager = createAgentExchangePermissionManager({
    profiles: [profile],
    store: {
      ...f.store,
      findReusable: async () => {
        throw new Error("connection refused");
      },
    },
    authority: f.authority,
  });
  for (let attempt = 0; attempt < 3; attempt += 1)
    await expect(manager.reusable(input)).rejects.toThrow();
  expect((await check()).status).toBe("fail");
});
