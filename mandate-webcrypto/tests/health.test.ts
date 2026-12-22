import {
  clearAgentExchangeHealthLog,
  createAgentExchangeHealthChecks,
  type AgentExchangeHealthCheckName,
} from "@absolutejs/agent-exchange/health";
import { beforeEach, expect, test } from "bun:test";
import {
  createWebCryptoMandateJwsSigner,
  createWebCryptoMandateJwsVerifier,
} from "../src";

beforeEach(() => clearAgentExchangeHealthLog());

const run = (name: AgentExchangeHealthCheckName) => {
  const check = createAgentExchangeHealthChecks({ graceMs: 0 }).find(
    (candidate) => candidate.name === name,
  );
  if (!check) throw new Error(name);
  return check.check();
};

const TYPE = "absolute-agent-exchange-mandate+jws";
const issuer = { authority: "https://owner.example", subject: "owner-1" };

const signed = async () => {
  const keys = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const compactJws = await createWebCryptoMandateJwsSigner({
    keyId: "key-1",
    privateKey: keys.privateKey,
  }).sign({ payload: new TextEncoder().encode("{}"), type: TYPE });
  return { compactJws, keys };
};

test("an unknown key ID is an answer, not the key directory failing", async () => {
  const { compactJws } = await signed();
  const verifier = createWebCryptoMandateJwsVerifier({
    keys: { resolve: () => undefined },
  });
  await expect(
    verifier.verify({ compactJws, expectedIssuer: issuer, type: TYPE }),
  ).rejects.toThrow("unknown mandate JWS key");
  expect((await run("agent_exchange_mandates")).status).toBe("pass");
});

test("a key directory that can't be read counts; one handing out wrong keys fails at once", async () => {
  const { compactJws, keys } = await signed();
  const unreachable = createWebCryptoMandateJwsVerifier({
    keys: {
      resolve: () => {
        throw new TypeError("fetch failed");
      },
    },
  });
  await expect(
    unreachable.verify({ compactJws, expectedIssuer: issuer, type: TYPE }),
  ).rejects.toThrow();
  expect(await run("agent_exchange_mandates")).toMatchObject({
    observed: { failing: ["verifier.keys"] },
    status: "warn",
  });

  const wrongKey = createWebCryptoMandateJwsVerifier({
    keys: { resolve: () => keys.privateKey },
  });
  await expect(
    wrongKey.verify({ compactJws, expectedIssuer: issuer, type: TYPE }),
  ).rejects.toThrow("ES256");
  expect(await run("agent_exchange_mandates")).toMatchObject({
    message: expect.stringContaining("refuses the app's credentials"),
    status: "fail",
  });
});
