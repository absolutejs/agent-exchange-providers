import {
  AgentExchangeError,
  exchangeRequestDigest,
  validateExchangeReceipt,
  validateAgentExchangeRequest,
  type AgentExchangeDelivery,
  type AgentExchangeReceipt,
  type AgentExchangeReceiver,
  type AgentExchangeRequest,
  type AgentExchangeTransport,
  type SignedAgentExchangeStandingMandate,
} from "@absolutejs/agent-exchange";
import {
  agentExchangeFailure,
  recordAgentExchangeCall,
  recordAgentExchangeProblem,
  watchAgentExchangeCalls,
} from "@absolutejs/agent-exchange/health";
import type {
  MessagingHandler,
  SecureMessagingApplicationHandler,
  SecureMessagingClient,
} from "@absolutejs/secure-messaging";

export const AGENT_EXCHANGE_SECURE_MESSAGING_CONTRACT = 3 as const;
export const AGENT_EXCHANGE_SECURE_MESSAGING_REQUEST_PURPOSE =
  "org.absolutejs.agent-exchange.request.v3" as const;
export const AGENT_EXCHANGE_SECURE_MESSAGING_RECEIPT_PURPOSE =
  "org.absolutejs.agent-exchange.receipt.v3" as const;

const DEFAULT_MAXIMUM_ENVELOPE_BYTES = 1_048_576;
const DEFAULT_MAXIMUM_JWS_BYTES = 65_536;
const DEFAULT_MAXIMUM_TTL_MS = 300_000;
const DEFAULT_OUTER_EXPIRY_SKEW_MS = 5_000;
const DEFAULT_SEND_TIMEOUT_MS = 30_000;
const DEFAULT_POLL_INTERVAL_MS = 250;
const MAXIMUM_IDENTIFIER_BYTES = 512;
const encoder = new TextEncoder();

type JsonObject = Record<string, unknown>;

export type AgentExchangeSecureMessagingRoute = {
  readonly conversationId: string;
  readonly recipientDeviceId: string;
};

export type AgentExchangeSecureMessagingReceiptSaveResult =
  "conflict" | "duplicate" | "saved";

export type AgentExchangeSecureMessagingReceiptRecord = {
  readonly expiresAt: number;
  readonly receipt: AgentExchangeReceipt;
};

export type AgentExchangeSecureMessagingReceiptStore = {
  readonly protected?: true;
  readonly get: (input: {
    readonly exchangeId: string;
    readonly now: number;
  }) => Promise<AgentExchangeSecureMessagingReceiptRecord | undefined>;
  readonly save: (
    input: AgentExchangeSecureMessagingReceiptRecord & {
      readonly now: number;
    },
  ) => Promise<AgentExchangeSecureMessagingReceiptSaveResult>;
};

export type AgentExchangeSecureMessagingTransportOptions = {
  readonly client: Pick<SecureMessagingClient, "send">;
  readonly maximumEnvelopeBytes?: number;
  readonly maximumJwsBytes?: number;
  readonly maximumTtlMs?: number;
  readonly now?: () => number;
  readonly pollIntervalMs?: number;
  readonly synthetic?: true;
  readonly receipts: AgentExchangeSecureMessagingReceiptStore;
  readonly resolveRoute: (
    request: AgentExchangeRequest,
  ) =>
    | Promise<AgentExchangeSecureMessagingRoute>
    | AgentExchangeSecureMessagingRoute;
  readonly resolveSignedMandate?: (
    request: AgentExchangeRequest,
  ) =>
    | Promise<SignedAgentExchangeStandingMandate | undefined>
    | SignedAgentExchangeStandingMandate
    | undefined;
  /** How long one send may take before it counts as timed out. Default
   *  30 s, and never past the exchange's own expiry. */
  readonly sendTimeoutMs?: number;
  readonly sleep?: (milliseconds: number) => Promise<void>;
};

export type AgentExchangeSecureMessagingRequestAuthorization = {
  readonly conversationId: string;
  readonly delivery: AgentExchangeDelivery;
  readonly senderCredential: Uint8Array;
  readonly senderDeviceId: string;
  readonly signedMandate?: SignedAgentExchangeStandingMandate;
};

type WriteHandler = Extract<MessagingHandler, { kind: "write" }>;
export type AgentExchangeSecureMessagingHandlerOptions = Pick<
  WriteHandler,
  "ledger" | "authorize"
> & {
  readonly authorizeReceipt: (input: {
    exchangeId: string;
    senderDeviceId: string;
    conversationId: string;
    senderCredential: AgentExchangeSecureMessagingRequestAuthorization["senderCredential"];
  }) => Promise<AgentExchangeRequest>;

  readonly allowInsecureLocalhost?: boolean;
  readonly authorizeRequest: (
    input: AgentExchangeSecureMessagingRequestAuthorization,
  ) => Promise<unknown> | unknown;
  readonly localDeviceId: string;
  readonly maximumEnvelopeBytes?: number;
  readonly maximumJwsBytes?: number;
  readonly maximumOuterExpirySkewMs?: number;
  readonly maximumTtlMs?: number;
  readonly now?: () => number;
  readonly synthetic?: true;
  readonly receipts: AgentExchangeSecureMessagingReceiptStore;
  readonly receiver: AgentExchangeReceiver;
};

type RequestWireMessage = {
  readonly contract: typeof AGENT_EXCHANGE_SECURE_MESSAGING_CONTRACT;
  readonly delivery: {
    readonly authenticatedContext: AgentExchangeDelivery["authenticatedContext"];
    readonly envelope: Uint8Array;
    readonly recipientKeyId: string;
    readonly request: AgentExchangeRequest;
  };
  readonly kind: "request";
  readonly mandateJws?: string;
};

type ReceiptWireMessage = {
  readonly contract: typeof AGENT_EXCHANGE_SECURE_MESSAGING_CONTRACT;
  readonly expiresAt: number;
  readonly kind: "receipt";
  readonly receipt: AgentExchangeReceipt;
  readonly recipientDeviceId: string;
  readonly requesterDeviceId: string;
};

type WireMessage = ReceiptWireMessage | RequestWireMessage;

const isObject = (value: unknown): value is JsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const exactKeys = (value: JsonObject, allowed: readonly string[]) => {
  const names = new Set(allowed);
  if (Object.keys(value).some((key) => !names.has(key)))
    throw new Error("Agent Exchange secure-messaging message was rejected");
};

const objectValue = (value: unknown) => {
  if (!isObject(value))
    throw new Error("Agent Exchange secure-messaging message was rejected");
  return value;
};

const boundedString = (value: unknown, maximumBytes: number) => {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    encoder.encode(value).byteLength > maximumBytes
  )
    throw new Error("Agent Exchange secure-messaging message was rejected");
  return value;
};

const base64urlEncode = (bytes: Uint8Array) => {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/u, "");
};

const base64urlDecode = (value: unknown, maximumBytes: number) => {
  const encoded = boundedString(value, Math.ceil((maximumBytes * 4) / 3) + 4);
  if (!/^[A-Za-z0-9_-]+$/u.test(encoded) || encoded.length % 4 === 1)
    throw new Error("Agent Exchange secure-messaging message was rejected");
  const padding = "=".repeat((4 - (encoded.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(encoded.replaceAll("-", "+").replaceAll("_", "/") + padding);
  } catch {
    throw new Error("Agent Exchange secure-messaging message was rejected");
  }
  if (binary.length === 0 || binary.length > maximumBytes)
    throw new Error("Agent Exchange secure-messaging message was rejected");
  const decoded = Uint8Array.from(binary, (character) =>
    character.charCodeAt(0),
  );
  if (base64urlEncode(decoded) !== encoded)
    throw new Error("Agent Exchange secure-messaging message was rejected");
  return decoded;
};

const assertIdentityShape = (value: unknown) => {
  const identity = objectValue(value);
  exactKeys(identity, [
    "agentId",
    "authority",
    "delegationId",
    "deviceId",
    "subject",
  ]);
};

const assertAssuranceShape = (value: unknown) => {
  const assurance = objectValue(value);
  exactKeys(assurance, ["approval", "credential", "execution"]);
};

const assertRequestShape = (value: unknown) => {
  const request = objectValue(value);
  exactKeys(request, [
    "actionId",
    "assurance",
    "createdAt",
    "exchangeId",
    "expiresAt",
    "idempotencyKey",
    "mandateId",
    "maximumUses",
    "nonce",
    "processingMode",
    "purpose",
    "recipient",
    "requester",
    "resource",
    "risk",
    "secretKind",
  ]);
  assertAssuranceShape(request.assurance);
  assertIdentityShape(request.recipient);
  assertIdentityShape(request.requester);
  const resource = objectValue(request.resource);
  exactKeys(resource, [
    "accountRef",
    "challengeId",
    "operation",
    "origin",
    "provider",
  ]);
};

const assertContextShape = (value: unknown) => {
  const context = objectValue(value);
  exactKeys(context, [
    "conversationId",
    "expiresAt",
    "purpose",
    "securityEpoch",
    "senderId",
  ]);
};

const parseReceipt = (value: unknown): AgentExchangeReceipt => {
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
  assertAssuranceShape(receipt.assurance);
  if (
    typeof receipt.requestDigest !== "string" ||
    !/^[a-f0-9]{64}$/.test(receipt.requestDigest) ||
    !Number.isSafeInteger(receipt.completedAt) ||
    boundedString(receipt.consentId, MAXIMUM_IDENTIFIER_BYTES).length === 0 ||
    boundedString(receipt.exchangeId, MAXIMUM_IDENTIFIER_BYTES).length === 0 ||
    receipt.maximumUses !== 1 ||
    receipt.modelObservedSecret !== false ||
    receipt.processingMode !== "tool-confined" ||
    (receipt.reference !== undefined &&
      boundedString(receipt.reference, 2_048).length === 0) ||
    receipt.status !== "submitted"
  )
    throw new Error("Agent Exchange secure-messaging receipt was rejected");
  return receipt as AgentExchangeReceipt;
};

const parseWireMessage = (
  bytes: Uint8Array,
  options: {
    readonly allowInsecureLocalhost: boolean;
    readonly maximumEnvelopeBytes: number;
    readonly maximumJwsBytes: number;
    readonly maximumTtlMs: number;
    readonly now: number;
  },
): WireMessage => {
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new Error("Agent Exchange secure-messaging message was rejected");
  }
  const message = objectValue(value);
  if (message.contract !== AGENT_EXCHANGE_SECURE_MESSAGING_CONTRACT)
    throw new Error("Agent Exchange secure-messaging message was rejected");
  if (message.kind === "request") {
    exactKeys(message, ["contract", "delivery", "kind", "mandateJws"]);
    const delivery = objectValue(message.delivery);
    exactKeys(delivery, [
      "authenticatedContext",
      "envelope",
      "recipientKeyId",
      "request",
    ]);
    assertContextShape(delivery.authenticatedContext);
    assertRequestShape(delivery.request);
    const request = delivery.request as AgentExchangeRequest;
    validateAgentExchangeRequest(request, {
      allowInsecureLocalhost: options.allowInsecureLocalhost,
      maxTtlMs: options.maximumTtlMs,
      now: options.now,
    });
    const mandateJws =
      message.mandateJws === undefined
        ? undefined
        : boundedString(message.mandateJws, options.maximumJwsBytes);
    if (
      (request.assurance.approval === "standing-mandate") !==
      (mandateJws !== undefined)
    )
      throw new Error("Agent Exchange secure-messaging mandate was rejected");
    return Object.freeze({
      contract: AGENT_EXCHANGE_SECURE_MESSAGING_CONTRACT,
      delivery: Object.freeze({
        authenticatedContext:
          delivery.authenticatedContext as AgentExchangeDelivery["authenticatedContext"],
        envelope: base64urlDecode(
          delivery.envelope,
          options.maximumEnvelopeBytes,
        ),
        recipientKeyId: boundedString(
          delivery.recipientKeyId,
          MAXIMUM_IDENTIFIER_BYTES,
        ),
        request,
      }),
      kind: "request",
      ...(mandateJws === undefined ? {} : { mandateJws }),
    });
  }
  if (message.kind === "receipt") {
    exactKeys(message, [
      "contract",
      "expiresAt",
      "kind",
      "receipt",
      "recipientDeviceId",
      "requesterDeviceId",
    ]);
    const expiresAt = message.expiresAt;
    if (
      typeof expiresAt !== "number" ||
      !Number.isSafeInteger(expiresAt) ||
      expiresAt <= options.now ||
      expiresAt - options.now > options.maximumTtlMs
    )
      throw new Error("Agent Exchange secure-messaging receipt was rejected");
    return Object.freeze({
      contract: AGENT_EXCHANGE_SECURE_MESSAGING_CONTRACT,
      expiresAt,
      kind: "receipt",
      receipt: parseReceipt(message.receipt),
      recipientDeviceId: boundedString(
        message.recipientDeviceId,
        MAXIMUM_IDENTIFIER_BYTES,
      ),
      requesterDeviceId: boundedString(
        message.requesterDeviceId,
        MAXIMUM_IDENTIFIER_BYTES,
      ),
    });
  }
  throw new Error("Agent Exchange secure-messaging message was rejected");
};

const encode = (value: unknown) => encoder.encode(JSON.stringify(value));

const encodeRequest = (
  delivery: AgentExchangeDelivery,
  signedMandate: SignedAgentExchangeStandingMandate | undefined,
) =>
  encode({
    contract: AGENT_EXCHANGE_SECURE_MESSAGING_CONTRACT,
    delivery: {
      authenticatedContext: delivery.authenticatedContext,
      envelope: base64urlEncode(delivery.envelope),
      recipientKeyId: delivery.recipientKeyId,
      request: delivery.request,
    },
    kind: "request",
    ...(signedMandate === undefined
      ? {}
      : { mandateJws: signedMandate.compactJws }),
  });

const encodeReceipt = (
  receipt: AgentExchangeReceipt,
  expiresAt: number,
  requesterDeviceId: string,
  recipientDeviceId: string,
) =>
  encode({
    contract: AGENT_EXCHANGE_SECURE_MESSAGING_CONTRACT,
    expiresAt,
    kind: "receipt",
    receipt,
    recipientDeviceId,
    requesterDeviceId,
  });

const sameAssurance = (
  left: AgentExchangeReceipt["assurance"],
  right: AgentExchangeReceipt["assurance"],
) =>
  left.approval === right.approval &&
  left.credential === right.credential &&
  left.execution === right.execution;

const sameReceipt = (left: AgentExchangeReceipt, right: AgentExchangeReceipt) =>
  left.requestDigest === right.requestDigest &&
  sameAssurance(left.assurance, right.assurance) &&
  left.completedAt === right.completedAt &&
  left.consentId === right.consentId &&
  left.exchangeId === right.exchangeId &&
  left.maximumUses === right.maximumUses &&
  left.modelObservedSecret === right.modelObservedSecret &&
  left.processingMode === right.processingMode &&
  left.reference === right.reference &&
  left.status === right.status;

const validReceiptFor = (
  receipt: AgentExchangeReceipt,
  request: AgentExchangeRequest,
) =>
  receipt.exchangeId === request.exchangeId &&
  sameAssurance(receipt.assurance, request.assurance) &&
  receipt.completedAt >= request.createdAt &&
  receipt.completedAt <= request.expiresAt &&
  receipt.maximumUses === 1 &&
  receipt.modelObservedSecret === false &&
  receipt.processingMode === "tool-confined" &&
  receipt.status === "submitted";

const positiveLimit = (value: number, label: string) => {
  if (!Number.isSafeInteger(value) || value < 1)
    throw new Error(`${label} must be a positive safe integer`);
  return value;
};

export const createMemoryAgentExchangeSecureMessagingReceiptStore =
  (): AgentExchangeSecureMessagingReceiptStore => {
    const receipts = new Map<
      string,
      AgentExchangeSecureMessagingReceiptRecord
    >();
    return Object.freeze({
      get: async ({ exchangeId, now }) => {
        const existing = receipts.get(exchangeId);
        if (existing === undefined) return undefined;
        if (existing.expiresAt <= now) {
          receipts.delete(exchangeId);
          return undefined;
        }
        return existing;
      },
      save: async ({ expiresAt, now, receipt }) => {
        if (
          !Number.isSafeInteger(expiresAt) ||
          !Number.isSafeInteger(now) ||
          expiresAt <= now
        )
          return "conflict";
        const existing = receipts.get(receipt.exchangeId);
        if (existing !== undefined && existing.expiresAt <= now)
          receipts.delete(receipt.exchangeId);
        const live = receipts.get(receipt.exchangeId);
        if (live !== undefined)
          return live.expiresAt === expiresAt &&
            sameReceipt(live.receipt, receipt)
            ? "duplicate"
            : "conflict";
        receipts.set(
          receipt.exchangeId,
          Object.freeze({
            expiresAt,
            receipt: Object.freeze({
              ...receipt,
              assurance: Object.freeze({ ...receipt.assurance }),
            }),
          }),
        );
        return "saved";
      },
    });
  };

/** Reject with a TimeoutError once `milliseconds` pass. */
const withinTime = async <Result>(
  work: Promise<Result>,
  milliseconds: number,
): Promise<Result> => {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () =>
        reject(
          agentExchangeFailure("timeout", "Secure-messaging send timed out", {
            name: "TimeoutError",
          }),
        ),
      milliseconds,
    );
  });
  try {
    return await Promise.race([work, late]);
  } finally {
    clearTimeout(timer);
  }
};

/** A receipt or route that can't belong to this exchange. */
const mismatched = () =>
  new AgentExchangeError("transport_failed", {
    cause: agentExchangeFailure("invalid"),
  });

export const createAgentExchangeSecureMessagingTransport = (
  options: AgentExchangeSecureMessagingTransportOptions,
): AgentExchangeTransport => {
  const now = options.now ?? Date.now;
  // The receipt store, route resolution and sends are judged under
  // agent_exchange_messaging; the delivery as a whole stays under delivery.
  if (options.synthetic !== true && options.receipts.protected !== true)
    throw Error("Protected exchange receipts required");
  const receipts = watchAgentExchangeCalls("messaging", options.receipts, {
    prefix: "receipts.",
  });
  const sendTimeoutMs = positiveLimit(
    options.sendTimeoutMs ?? DEFAULT_SEND_TIMEOUT_MS,
    "Send timeout",
  );
  const sleep =
    options.sleep ??
    ((milliseconds: number) =>
      new Promise<void>((resolve) => setTimeout(resolve, milliseconds)));
  const pollIntervalMs = positiveLimit(
    options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS,
    "Receipt polling interval",
  );
  const maximumTtlMs = positiveLimit(
    options.maximumTtlMs ?? DEFAULT_MAXIMUM_TTL_MS,
    "Maximum transport lifetime",
  );
  const maximumEnvelopeBytes = positiveLimit(
    options.maximumEnvelopeBytes ?? DEFAULT_MAXIMUM_ENVELOPE_BYTES,
    "Maximum envelope size",
  );
  const maximumJwsBytes = positiveLimit(
    options.maximumJwsBytes ?? DEFAULT_MAXIMUM_JWS_BYTES,
    "Maximum mandate size",
  );

  return Object.freeze({
    deliver: async (delivery) => {
      delivery = structuredClone(delivery);
      const request = delivery.request;
      const expectedDigest = await exchangeRequestDigest(request);
      const requesterDeviceId = request.requester.deviceId;
      const recipientDeviceId = request.recipient.deviceId;
      if (!requesterDeviceId || !recipientDeviceId)
        throw new AgentExchangeError("transport_failed");
      const existing = await receipts.get({
        exchangeId: request.exchangeId,
        now: now(),
      });
      if (existing !== undefined) {
        if (
          existing.expiresAt !== request.expiresAt ||
          existing.receipt.requestDigest !== expectedDigest ||
          now() >= request.expiresAt ||
          !validReceiptFor(existing.receipt, request)
        )
          throw mismatched();
        validateExchangeReceipt(
          existing.receipt,
          request,
          expectedDigest,
          now(),
        );
        return existing.receipt;
      }
      const currentTime = now();
      const ttlMs = request.expiresAt - currentTime;
      if (ttlMs < 1 || ttlMs > maximumTtlMs)
        throw new AgentExchangeError("transport_failed");
      const route = await recordAgentExchangeCall(
        "messaging",
        "resolveRoute",
        () => options.resolveRoute(request),
        (resolved) =>
          resolved.recipientDeviceId === recipientDeviceId &&
          resolved.conversationId.length > 0,
      );
      if (
        route.recipientDeviceId !== recipientDeviceId ||
        route.conversationId.length === 0
      )
        throw mismatched();
      const signedMandate = await options.resolveSignedMandate?.(request);
      if (
        (request.assurance.approval === "standing-mandate") !==
          (signedMandate !== undefined) ||
        (signedMandate !== undefined &&
          encoder.encode(signedMandate.compactJws).byteLength > maximumJwsBytes)
      )
        throw new AgentExchangeError("transport_failed");
      if (delivery.envelope.byteLength > maximumEnvelopeBytes)
        throw new AgentExchangeError("transport_failed");
      const plaintext = encodeRequest(delivery, signedMandate);
      try {
        await recordAgentExchangeCall("messaging", "send", () =>
          withinTime(
            Promise.resolve(
              options.client.send({
                conversationId: route.conversationId,
                id: `${request.exchangeId}:request`,
                plaintext,
                purpose: AGENT_EXCHANGE_SECURE_MESSAGING_REQUEST_PURPOSE,
                recipientDeviceId,
                ttlMs,
              }),
            ),
            Math.min(sendTimeoutMs, Math.max(1, request.expiresAt - now())),
          ),
        );
      } finally {
        plaintext.fill(0);
      }
      while (now() < request.expiresAt) {
        const receipt = await receipts.get({
          exchangeId: request.exchangeId,
          now: now(),
        });
        if (receipt !== undefined) {
          if (
            receipt.expiresAt !== request.expiresAt ||
            receipt.receipt.requestDigest !== expectedDigest ||
            now() >= request.expiresAt ||
            !validReceiptFor(receipt.receipt, request)
          )
            throw mismatched();
          validateExchangeReceipt(
            receipt.receipt,
            request,
            expectedDigest,
            now(),
          );
          return receipt.receipt;
        }
        await sleep(Math.min(pollIntervalMs, request.expiresAt - now()));
      }
      // Sent, but no receipt came back before the exchange expired.
      throw new AgentExchangeError("transport_failed", {
        cause: agentExchangeFailure("timeout", "No receipt before expiry", {
          name: "TimeoutError",
        }),
      });
    },
  });
};

export const createAgentExchangeSecureMessagingHandler = (
  options: AgentExchangeSecureMessagingHandlerOptions,
): WriteHandler => {
  if (
    options.ledger?.durable !== true ||
    options.ledger.protected !== true ||
    typeof options.ledger.execute !== "function" ||
    typeof options.authorize !== "function"
  )
    throw Error("Protected write authorization required");

  const now = options.now ?? Date.now;
  const maximumTtlMs = positiveLimit(
    options.maximumTtlMs ?? DEFAULT_MAXIMUM_TTL_MS,
    "Maximum handler lifetime",
  );
  const maximumEnvelopeBytes = positiveLimit(
    options.maximumEnvelopeBytes ?? DEFAULT_MAXIMUM_ENVELOPE_BYTES,
    "Maximum envelope size",
  );
  const maximumJwsBytes = positiveLimit(
    options.maximumJwsBytes ?? DEFAULT_MAXIMUM_JWS_BYTES,
    "Maximum mandate size",
  );
  const maximumOuterExpirySkewMs = positiveLimit(
    options.maximumOuterExpirySkewMs ?? DEFAULT_OUTER_EXPIRY_SKEW_MS,
    "Maximum outer expiry skew",
  );
  boundedString(options.localDeviceId, MAXIMUM_IDENTIFIER_BYTES);
  if (options.synthetic !== true && options.receipts.protected !== true)
    throw Error("Protected exchange receipts required");
  const receipts = watchAgentExchangeCalls("messaging", options.receipts, {
    prefix: "receipts.",
  });

  const handle: SecureMessagingApplicationHandler = async ({ message }) => {
    const wire = parseWireMessage(message.plaintext, {
      allowInsecureLocalhost: options.allowInsecureLocalhost ?? false,
      maximumEnvelopeBytes,
      maximumJwsBytes,
      maximumTtlMs,
      now: now(),
    });
    if (wire.kind === "receipt") {
      if (
        message.authenticatedContext.purpose !==
          AGENT_EXCHANGE_SECURE_MESSAGING_RECEIPT_PURPOSE ||
        message.authenticatedContext.senderId !== wire.recipientDeviceId ||
        wire.requesterDeviceId !== options.localDeviceId
      )
        throw new Error("Agent Exchange secure-messaging receipt was rejected");
      try {
        const expected = structuredClone(
          await options.authorizeReceipt({
            exchangeId: wire.receipt.exchangeId,
            senderDeviceId: wire.recipientDeviceId,
            conversationId: message.authenticatedContext.conversationId,
            senderCredential: message.senderCredential,
          }),
        );
        if (
          expected.requester.deviceId !== wire.requesterDeviceId ||
          expected.recipient.deviceId !== wire.recipientDeviceId ||
          expected.expiresAt !== wire.expiresAt ||
          wire.expiresAt <= now()
        )
          throw Error();
        validateExchangeReceipt(
          wire.receipt,
          expected,
          await exchangeRequestDigest(expected),
          now(),
        );
      } catch {
        throw Error("Agent Exchange secure-messaging receipt was rejected");
      }
      const saved = await receipts.save({
        expiresAt: wire.expiresAt,
        now: now(),
        receipt: wire.receipt,
      });
      if (saved === "conflict") {
        // A second, different receipt for one exchange.
        recordAgentExchangeProblem("messaging", "receipts.save", "conflict");
        throw new Error("Agent Exchange secure-messaging receipt conflicted");
      }
      return [];
    }

    const delivery: AgentExchangeDelivery = wire.delivery;
    const request = delivery.request;
    const requesterDeviceId = request.requester.deviceId;
    const recipientDeviceId = request.recipient.deviceId;
    const outerExpiry = message.authenticatedContext.expiresAt;
    if (
      message.authenticatedContext.purpose !==
        AGENT_EXCHANGE_SECURE_MESSAGING_REQUEST_PURPOSE ||
      message.authenticatedContext.senderId !== requesterDeviceId ||
      recipientDeviceId !== options.localDeviceId ||
      outerExpiry === undefined ||
      outerExpiry < request.expiresAt ||
      outerExpiry - request.expiresAt > maximumOuterExpirySkewMs
    )
      throw new Error("Agent Exchange secure-messaging request was rejected");
    const signedMandate =
      wire.mandateJws === undefined
        ? undefined
        : Object.freeze({ compactJws: wire.mandateJws });
    try {
      await options.authorizeRequest({
        conversationId: message.authenticatedContext.conversationId,
        delivery,
        senderCredential: message.senderCredential,
        senderDeviceId: message.authenticatedContext.senderId,
        ...(signedMandate === undefined ? {} : { signedMandate }),
      });
      const receipt = await options.receiver.receive(delivery);
      validateExchangeReceipt(
        receipt,
        request,
        await exchangeRequestDigest(request),
        now(),
      );
      const ttlMs = request.expiresAt - now();
      if (ttlMs < 1)
        throw new Error("Agent Exchange secure-messaging request expired");
      return [
        {
          id: `${request.exchangeId}:receipt`,
          plaintext: encodeReceipt(
            receipt,
            request.expiresAt,
            requesterDeviceId,
            recipientDeviceId,
          ),
          purpose: AGENT_EXCHANGE_SECURE_MESSAGING_RECEIPT_PURPOSE,
          recipientDeviceId: requesterDeviceId,
          ttlMs,
        },
      ];
    } finally {
      delivery.envelope.fill(0);
    }
  };
  return {
    kind: "write",
    ledger: options.ledger,
    authorize: options.authorize,
    handle,
  };
};
