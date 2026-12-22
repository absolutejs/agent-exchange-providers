import type { AgentExchangeReceipt } from "@absolutejs/agent-exchange";
import { recordAgentExchangeCall } from "@absolutejs/agent-exchange/health";
import type {
  AgentExchangeSecureMessagingReceiptSaveResult,
  AgentExchangeSecureMessagingReceiptStore,
} from "@absolutejs/agent-exchange-secure-messaging";

const encoder = new TextEncoder();
const MAXIMUM_IDENTIFIER_BYTES = 512;
const MAXIMUM_PAYLOAD_BYTES = 16 * 1024;

export type AgentExchangeReceiptRedisClient = {
  readonly eval: (
    script: string,
    keys: readonly string[],
    arguments_: readonly string[],
  ) => Promise<unknown>;
  readonly get: (key: string) => Promise<string | undefined | null>;
};

export type AgentExchangeReceiptPostgresClient = {
  readonly query: <Row = Record<string, unknown>>(
    text: string,
    values: readonly unknown[],
  ) => Promise<{ readonly rowCount: number; readonly rows: readonly Row[] }>;
};

export type AgentExchangeReceiptPostgresStore =
  AgentExchangeSecureMessagingReceiptStore & {
    readonly deleteExpired: (input: {
      readonly batchSize?: number;
      readonly now: number;
    }) => Promise<number>;
  };

export const AGENT_EXCHANGE_RECEIPT_POSTGRES_MIGRATION = `
CREATE TABLE IF NOT EXISTS absolute_agent_exchange_secure_messaging_receipts (
  tenant_digest TEXT NOT NULL,
  exchange_digest TEXT NOT NULL,
  receipt_json TEXT NOT NULL,
  expires_at BIGINT NOT NULL,
  save_token TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (tenant_digest, exchange_digest),
  CHECK (octet_length(receipt_json) BETWEEN 1 AND 16384),
  CHECK (expires_at > created_at)
);
CREATE INDEX IF NOT EXISTS absolute_agent_exchange_sm_receipts_expiry_idx
  ON absolute_agent_exchange_secure_messaging_receipts (expires_at);
`.trim();

export const AGENT_EXCHANGE_RECEIPT_REDIS_SAVE_SCRIPT = `
local current = redis.call('GET', KEYS[1])
if current then
  if current == ARGV[1] then return 'duplicate' end
  return 'conflict'
end
redis.call('SET', KEYS[1], ARGV[1], 'PXAT', ARGV[2])
return 'saved'
`.trim();

const POSTGRES_SAVE = `
INSERT INTO absolute_agent_exchange_secure_messaging_receipts
  (tenant_digest, exchange_digest, receipt_json, expires_at, save_token, created_at)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (tenant_digest, exchange_digest) DO UPDATE
  SET tenant_digest = absolute_agent_exchange_secure_messaging_receipts.tenant_digest
RETURNING receipt_json, expires_at, save_token
`.trim();

const POSTGRES_DELETE_EXPIRED = `
DELETE FROM absolute_agent_exchange_secure_messaging_receipts
WHERE ctid IN (
  SELECT ctid
  FROM absolute_agent_exchange_secure_messaging_receipts
  WHERE expires_at <= $1 AND tenant_digest = $3
  ORDER BY expires_at
  LIMIT $2
)
`.trim();

const fail = (): never => {
  throw new Error("Agent Exchange receipt store failed");
};

/* What the store holds, or what the database or Redis answered, isn't a
 * receipt record: a corrupt row or a script that doesn't match. Agent
 * Exchange health reads the kind; the message stays the same. */
const corrupt = (): never => {
  throw Object.assign(new Error("Agent Exchange receipt store failed"), {
    agentExchangeFailure: "invalid",
  });
};

const boundedIdentifier = (value: string) => {
  if (
    value.length === 0 ||
    encoder.encode(value).byteLength > MAXIMUM_IDENTIFIER_BYTES
  )
    fail();
  return value;
};

const exactKeys = (
  value: Record<string, unknown>,
  allowed: readonly string[],
) => {
  const names = new Set(allowed);
  if (Object.keys(value).some((key) => !names.has(key))) fail();
};

const objectValue = (value: unknown): Record<string, unknown> => {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    fail();
  return value as Record<string, unknown>;
};

const validateReceipt = (value: unknown): AgentExchangeReceipt => {
  const receipt = objectValue(value);
  exactKeys(receipt, [
    "requestDigest",
    "assurance",
    "completedAt",
    "consentId",
    "exchangeId",
    "maximumUses",
    "modelObservedSecret",
    "processingMode",
    "reference",
    "status",
  ]);
  const assurance = objectValue(receipt.assurance);
  exactKeys(assurance, ["approval", "credential", "execution"]);
  const validAssurance =
    (assurance.approval === "standing-mandate" &&
      assurance.credential === "token-confined-broker" &&
      assurance.execution === "purpose-bound") ||
    (assurance.approval === "webauthn-verifier-bound" &&
      (assurance.credential === "origin-bound" ||
        assurance.credential === "sender-constrained" ||
        assurance.credential === "token-confined-broker") &&
      assurance.execution === "purpose-bound") ||
    (assurance.approval === "policy" &&
      (assurance.credential === "bearer" ||
        assurance.credential === "origin-bound" ||
        assurance.credential === "sender-constrained") &&
      (assurance.execution === "general" ||
        assurance.execution === "purpose-bound"));
  if (
    typeof receipt.requestDigest !== "string" ||
    !/^[a-f0-9]{64}$/.test(receipt.requestDigest) ||
    !validAssurance ||
    !Number.isSafeInteger(receipt.completedAt) ||
    typeof receipt.consentId !== "string" ||
    typeof receipt.exchangeId !== "string" ||
    receipt.maximumUses !== 1 ||
    receipt.modelObservedSecret !== false ||
    receipt.processingMode !== "tool-confined" ||
    (receipt.reference !== undefined &&
      typeof receipt.reference !== "string") ||
    receipt.status !== "submitted"
  )
    fail();
  boundedIdentifier(receipt.consentId as string);
  boundedIdentifier(receipt.exchangeId as string);
  if (
    typeof receipt.reference === "string" &&
    (encoder.encode(receipt.reference).byteLength === 0 ||
      encoder.encode(receipt.reference).byteLength > 2_048)
  )
    fail();
  return receipt as AgentExchangeReceipt;
};

const serialize = (receipt: AgentExchangeReceipt) => {
  validateReceipt(receipt);
  const serialized = JSON.stringify({
    assurance: {
      approval: receipt.assurance.approval,
      credential: receipt.assurance.credential,
      execution: receipt.assurance.execution,
    },
    requestDigest: receipt.requestDigest,
    completedAt: receipt.completedAt,
    consentId: receipt.consentId,
    exchangeId: receipt.exchangeId,
    maximumUses: receipt.maximumUses,
    modelObservedSecret: receipt.modelObservedSecret,
    processingMode: receipt.processingMode,
    ...(receipt.reference === undefined
      ? {}
      : { reference: receipt.reference }),
    status: receipt.status,
  });
  if (encoder.encode(serialized).byteLength > MAXIMUM_PAYLOAD_BYTES) fail();
  return serialized;
};

const deserialize = (serialized: string, expectedExchangeId: string) => {
  if (
    serialized.length === 0 ||
    encoder.encode(serialized).byteLength > MAXIMUM_PAYLOAD_BYTES
  )
    corrupt();
  try {
    const receipt = validateReceipt(JSON.parse(serialized));
    if (receipt.exchangeId !== expectedExchangeId) corrupt();
    return Object.freeze({
      ...receipt,
      assurance: Object.freeze({ ...receipt.assurance }),
    });
  } catch {
    return corrupt();
  }
};

const redisRecord = (stored: string) => {
  try {
    const record = objectValue(JSON.parse(stored));
    exactKeys(record, ["expiresAt", "receipt"]);
    if (!Number.isSafeInteger(record.expiresAt)) corrupt();
    return record;
  } catch {
    return corrupt();
  }
};

const databaseTimestamp = (value: unknown) => {
  const timestamp =
    typeof value === "string" && /^(?:0|[1-9][0-9]*)$/u.test(value)
      ? Number(value)
      : value;
  if (!Number.isSafeInteger(timestamp)) corrupt();
  return timestamp as number;
};

const base64url = (bytes: Uint8Array) => {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/u, "");
};

const digest = async (value: string) =>
  base64url(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", encoder.encode(value)),
    ),
  );

const storageIdentity = async (tenantId: string, exchangeId: string) => ({
  exchangeDigest: await digest(exchangeId),
  tenantDigest: await digest(tenantId),
});

const validateTimes = (expiresAt: number, now: number) => {
  if (
    !Number.isSafeInteger(expiresAt) ||
    !Number.isSafeInteger(now) ||
    expiresAt <= now
  )
    fail();
};

const saveResult = (
  value: unknown,
): AgentExchangeSecureMessagingReceiptSaveResult => {
  if (value === "saved" || value === "duplicate" || value === "conflict")
    return value;
  return corrupt();
};

export const createMemoryAgentExchangeReceiptStore = (options: {
  readonly tenantId: string;
}): AgentExchangeSecureMessagingReceiptStore => {
  boundedIdentifier(options.tenantId);
  const records = new Map<
    string,
    { readonly expiresAt: number; readonly serialized: string }
  >();
  return Object.freeze({
    get: async ({ exchangeId, now }) => {
      boundedIdentifier(exchangeId);
      if (!Number.isSafeInteger(now)) fail();
      const current = records.get(exchangeId);
      if (current === undefined) return undefined;
      if (current.expiresAt <= now) {
        records.delete(exchangeId);
        return undefined;
      }
      return Object.freeze({
        expiresAt: current.expiresAt,
        receipt: deserialize(current.serialized, exchangeId),
      });
    },
    save: async ({ expiresAt, now, receipt }) => {
      validateTimes(expiresAt, now);
      const serialized = serialize(receipt);
      const current = records.get(receipt.exchangeId);
      if (current !== undefined && current.expiresAt <= now)
        records.delete(receipt.exchangeId);
      const live = records.get(receipt.exchangeId);
      if (live !== undefined)
        return live.expiresAt === expiresAt && live.serialized === serialized
          ? "duplicate"
          : "conflict";
      records.set(receipt.exchangeId, { expiresAt, serialized });
      return "saved";
    },
  });
};

export type ExchangeReceiptCodec = {
  seal(plaintext: string, context: string): Promise<string>;
  open(ciphertext: string, context: string): Promise<string>;
};
const protection = (options: {
  tenantId: string;
  codec: ExchangeReceiptCodec;
}) => {
  const { tenantId, codec } = options;
  if (
    !codec ||
    typeof codec.seal !== "function" ||
    typeof codec.open !== "function"
  )
    fail();
  const context = (id: string, expires: number) =>
    JSON.stringify(["receipt.v3", tenantId, id, expires]);
  async function read(value: unknown, id: string, expires: number) {
    try {
      if (
        typeof value !== "string" ||
        !value.startsWith("v3.") ||
        encoder.encode(value).length > MAXIMUM_PAYLOAD_BYTES
      )
        return corrupt();
      return deserialize(
        await codec.open(value.slice(3), context(id, expires)),
        id,
      );
    } catch {
      return corrupt();
    }
  }
  return {
    read,
    async write(receipt: AgentExchangeReceipt, expires: number) {
      try {
        const plain = serialize(receipt),
          id = receipt.exchangeId;
        const encoded = await codec.seal(plain, context(id, expires));
        if (typeof encoded !== "string" || !encoded || encoded === plain)
          return fail();
        const stored = "v3." + encoded;
        if (serialize(await read(stored, id, expires)) !== plain) return fail();
        return stored;
      } catch {
        return fail();
      }
    },
  };
};

export const createRedisAgentExchangeReceiptStore = (options: {
  readonly codec: ExchangeReceiptCodec;
  readonly client: AgentExchangeReceiptRedisClient;
  readonly keyPrefix?: string;
  readonly tenantId: string;
}): AgentExchangeSecureMessagingReceiptStore => {
  const codec = protection(options);
  boundedIdentifier(options.tenantId);
  const prefix = options.keyPrefix ?? "absolute:agent-exchange:sm-receipt:";
  if (prefix.length === 0 || prefix.length > 256) fail();
  const key = async (exchangeId: string) => {
    boundedIdentifier(exchangeId);
    const identity = await storageIdentity(options.tenantId, exchangeId);
    return `${prefix}${identity.tenantDigest}:${identity.exchangeDigest}`;
  };
  return Object.freeze({
    protected: true as const,
    get: async ({ exchangeId, now }) => {
      if (!Number.isSafeInteger(now)) fail();
      const stored = await options.client.get(await key(exchangeId));
      if (stored === undefined || stored === null) return undefined;
      const record = redisRecord(stored);
      if ((record.expiresAt as number) <= now) return undefined;
      return Object.freeze({
        expiresAt: record.expiresAt as number,
        receipt: await codec.read(
          record.receipt,
          exchangeId,
          record.expiresAt as number,
        ),
      });
    },
    save: async ({ expiresAt, now, receipt }) => {
      validateTimes(expiresAt, now);
      const serialized = JSON.stringify({
        expiresAt,
        receipt: await codec.write(receipt, expiresAt),
      });
      const result = saveResult(
        await options.client.eval(
          AGENT_EXCHANGE_RECEIPT_REDIS_SAVE_SCRIPT,
          [await key(receipt.exchangeId)],
          [serialized, String(expiresAt)],
        ),
      );
      if (result !== "conflict") return result;
      const previous = await options.client.get(await key(receipt.exchangeId));
      if (!previous) return "conflict";
      const record = redisRecord(previous);
      return record.expiresAt === expiresAt &&
        serialize(
          await codec.read(record.receipt, receipt.exchangeId, expiresAt),
        ) === serialize(receipt)
        ? "duplicate"
        : "conflict";
    },
  });
};

export const createPostgresAgentExchangeReceiptStore = (options: {
  readonly codec: ExchangeReceiptCodec;
  readonly client: AgentExchangeReceiptPostgresClient;
  readonly tenantId: string;
}): AgentExchangeReceiptPostgresStore => {
  const codec = protection(options);
  boundedIdentifier(options.tenantId);
  return Object.freeze({
    protected: true as const,
    deleteExpired: async ({ batchSize = 1_000, now }) => {
      if (
        !Number.isSafeInteger(now) ||
        !Number.isSafeInteger(batchSize) ||
        batchSize < 1 ||
        batchSize > 10_000
      )
        fail();
      // The app's own cleanup: nothing else watches it, and a cleanup that
      // keeps failing lets the table grow without a word.
      const result = await recordAgentExchangeCall(
        "messaging",
        "receipts.deleteExpired",
        async () =>
          options.client.query(POSTGRES_DELETE_EXPIRED, [
            now,
            batchSize,
            await digest(options.tenantId),
          ]),
      );
      return result.rowCount;
    },
    get: async ({ exchangeId, now }) => {
      boundedIdentifier(exchangeId);
      if (!Number.isSafeInteger(now)) fail();
      const identity = await storageIdentity(options.tenantId, exchangeId);
      const result = await options.client.query<{
        readonly expires_at: unknown;
        readonly receipt_json: unknown;
      }>(
        "SELECT receipt_json, expires_at FROM absolute_agent_exchange_secure_messaging_receipts WHERE tenant_digest = $1 AND exchange_digest = $2 AND expires_at > $3",
        [identity.tenantDigest, identity.exchangeDigest, now],
      );
      const stored = result.rows[0]?.receipt_json;
      if (stored === undefined) return undefined;
      if (typeof stored !== "string") return corrupt();
      return Object.freeze({
        expiresAt: databaseTimestamp(result.rows[0]?.expires_at),
        receipt: await codec.read(
          stored,
          exchangeId,
          databaseTimestamp(result.rows[0]?.expires_at),
        ),
      });
    },
    save: async ({ expiresAt, now, receipt }) => {
      validateTimes(expiresAt, now);
      const serialized = await codec.write(receipt, expiresAt);
      const identity = await storageIdentity(
        options.tenantId,
        receipt.exchangeId,
      );
      const saveToken = base64url(crypto.getRandomValues(new Uint8Array(32)));
      const result = await options.client.query<{
        readonly expires_at: unknown;
        readonly receipt_json: unknown;
        readonly save_token: unknown;
      }>(POSTGRES_SAVE, [
        identity.tenantDigest,
        identity.exchangeDigest,
        serialized,
        expiresAt,
        saveToken,
        now,
      ]);
      const row = result.rows[0] ?? corrupt();
      if (row.save_token === saveToken) return "saved";
      if (typeof row.receipt_json !== "string") corrupt();
      return databaseTimestamp(row.expires_at) === expiresAt &&
        serialize(
          await codec.read(row.receipt_json, receipt.exchangeId, expiresAt),
        ) === serialize(receipt)
        ? "duplicate"
        : "conflict";
    },
  });
};
