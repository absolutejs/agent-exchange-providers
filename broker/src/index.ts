import {
  recordAgentExchangeCall,
  recordAgentExchangeProblem,
  watchAgentExchangeCalls,
} from "@absolutejs/agent-exchange/health";
import {
  containsSensitiveValue,
  authorizeExchange,
  createExchangeDispatch,
  projectExchangeReference,
  exchangeRequestDigest,
  type ExchangeExecution,
  validateAgentExchangeRequest,
  type AgentExchangeRequest,
  type SensitiveValueSinkResult,
} from "@absolutejs/agent-exchange";

const MAX_IDENTIFIER_BYTES = 512;

export type TokenConfinedBrokerClaim = {
  readonly exchangeId: string;
  readonly expiresAt: number;
  readonly provider: string;
  readonly tenantId: string;
};

export type TokenConfinedBrokerClaimResult =
  "claimed" | "completed" | "conflict" | "revoked";

export type TokenConfinedBrokerStore = {
  readonly available: (scope: {
    exchangeId: string;
    tenantId: string;
  }) => Promise<boolean>;
  readonly claim: (
    claim: TokenConfinedBrokerClaim,
  ) => Promise<TokenConfinedBrokerClaimResult>;
  readonly complete: (input: {
    readonly exchangeId: string;
    readonly reference?: string;
    readonly tenantId: string;
  }) => Promise<boolean>;
  readonly fail: (input: {
    readonly exchangeId: string;
    readonly tenantId: string;
  }) => Promise<void>;
  readonly revoke: (input: {
    readonly exchangeId: string;
    readonly tenantId: string;
  }) => Promise<boolean>;
};

export type TokenConfinedCredential = {
  readonly accessToken: string;
  readonly expiresAt?: number;
};

export type TokenConfinedCredentialResolver = {
  readonly resolve: (input: {
    readonly accountRef: string;
    readonly exchangeId: string;
    readonly provider: string;
    readonly subject: string;
    readonly tenantId: string;
  }) => Promise<TokenConfinedCredential>;
};

export type TokenConfinedProviderExecutor = {
  readonly execute: (input: {
    readonly accessToken: string;
    readonly dispatchKey: string;
    readonly request: AgentExchangeRequest;
    readonly tenantId: string;
  }) => Promise<SensitiveValueSinkResult>;
};

export type TokenConfinedBrokerReceipt = {
  readonly requestDigest: string;
  readonly assurance: AgentExchangeRequest["assurance"];
  readonly brokerMode: "token-confined-broker";
  readonly completedAt: number;
  readonly exchangeId: string;
  readonly maximumUses: 1;
  readonly modelObservedSecret: false;
  readonly processingMode: "tool-confined";
  readonly provider: string;
  readonly reference?: string;
  readonly status: "submitted";
  readonly tenantId: string;
};

const validIdentifier = (value: string): boolean =>
  value.trim().length > 0 &&
  new TextEncoder().encode(value).byteLength <= MAX_IDENTIFIER_BYTES;

const assertRequest = (
  request: AgentExchangeRequest,
  tenantId: string,
  now: number,
): void => {
  if (
    !validIdentifier(tenantId) ||
    (request.assurance.approval !== "webauthn-verifier-bound" &&
      request.assurance.approval !== "standing-mandate") ||
    request.assurance.credential !== "token-confined-broker" ||
    request.assurance.execution !== "purpose-bound" ||
    request.processingMode !== "tool-confined" ||
    request.maximumUses !== 1 ||
    (request.assurance.approval === "standing-mandate" &&
      !validIdentifier(request.mandateId ?? "")) ||
    request.expiresAt <= now ||
    !validIdentifier(request.exchangeId) ||
    !validIdentifier(request.requester.subject) ||
    !validIdentifier(request.resource.accountRef) ||
    !validIdentifier(request.resource.operation) ||
    !validIdentifier(request.resource.provider)
  )
    throw new Error("Token-confined broker rejected the request");
};

export const createTokenConfinedBroker = (
  options: ExchangeExecution<TokenConfinedBrokerReceipt> & {
    readonly credentials: TokenConfinedCredentialResolver;
    readonly now?: () => number;
    readonly providers: Readonly<Record<string, TokenConfinedProviderExecutor>>;
    readonly store: TokenConfinedBrokerStore;
  },
) => {
  const now = options.now ?? Date.now;
  const dispatch = createExchangeDispatch<TokenConfinedBrokerReceipt>(
    options,
    "broker",
  );
  const guard = options.guard;
  // Recorded for the agent_exchange_broker health check.
  const store = watchAgentExchangeCalls("broker", options.store, {
    prefix: "store.",
  });

  return Object.freeze({
    execute: async (input: {
      readonly request: AgentExchangeRequest;
      readonly tenantId: string;
    }): Promise<TokenConfinedBrokerReceipt> => {
      input = structuredClone(input);
      const startedAt = now();
      assertRequest(input.request, input.tenantId, startedAt);
      if (guard !== "synthetic" && guard.tenantId !== input.tenantId)
        throw Error("Token-confined broker rejected the request");
      const provider = Object.hasOwn(
        options.providers,
        input.request.resource.provider,
      )
        ? options.providers[input.request.resource.provider]
        : undefined;
      if (!provider) throw Error("Token-confined broker rejected the request");
      const scope = {
        tenantId: input.tenantId,
        exchangeId: input.request.exchangeId,
      };
      try {
        validateAgentExchangeRequest(input.request, {
          allowInsecureLocalhost: false,
          maxTtlMs: 300000,
          now: startedAt,
        });
        const requestDigest = await exchangeRequestDigest(input.request);
        const grant = await authorizeExchange(
          guard,
          input.request,
          "credential",
          now,
        );
        if ((await store.available(scope)) !== true) throw Error();
        const result = await dispatch(
          input.request,
          grant,
          async (dispatchKey) => {
            await authorizeExchange(
              guard,
              input.request,
              "credential",
              now,
              grant,
            );
            const credential = await recordAgentExchangeCall(
              "broker",
              "credentials.resolve",
              () =>
                options.credentials.resolve({
                  accountRef: input.request.resource.accountRef,
                  exchangeId: input.request.exchangeId,
                  provider: input.request.resource.provider,
                  subject: input.request.requester.subject,
                  tenantId: input.tenantId,
                }),
              (resolved) => resolved.accessToken.length > 0,
            );
            const token = credential.accessToken;
            if (
              credential.expiresAt !== undefined &&
              (!Number.isSafeInteger(credential.expiresAt) ||
                credential.expiresAt <= now())
            ) {
              recordAgentExchangeProblem(
                "broker",
                "credentials.resolve",
                "expired",
              );
              throw new Error("credential unavailable");
            }
            if (token.length === 0) throw new Error("credential unavailable");
            const live = await authorizeExchange(
              guard,
              input.request,
              "provider",
              now,
              grant,
            );
            if (
              (await store.available(scope)) !== true ||
              now() >=
                Math.min(
                  input.request.expiresAt,
                  grant.expiresAt,
                  live.expiresAt,
                  credential.expiresAt ?? Infinity,
                )
            )
              throw Error();
            const providerKey = `provider.${input.request.resource.provider}`;
            const submitted = await recordAgentExchangeCall(
              "broker",
              providerKey,
              () =>
                provider.execute({
                  accessToken: token,
                  dispatchKey,
                  request: structuredClone(input.request),
                  tenantId: input.tenantId,
                }),
              (result) => result.status === "submitted",
            );
            if (
              containsSensitiveValue(submitted, new TextEncoder().encode(token))
            ) {
              recordAgentExchangeProblem("leaks", "broker result", "leak");
              throw new Error("unsafe provider result");
            }
            if (submitted.status !== "submitted")
              throw new Error("unsafe provider result");
            const completedAt = now();
            if (completedAt >= input.request.expiresAt)
              throw new Error("request expired");
            const receipt: TokenConfinedBrokerReceipt = Object.freeze({
              assurance: input.request.assurance,
              requestDigest,
              brokerMode: "token-confined-broker",
              completedAt,
              exchangeId: input.request.exchangeId,
              maximumUses: 1,
              modelObservedSecret: false,
              processingMode: "tool-confined",
              provider: input.request.resource.provider,
              ...projectExchangeReference(
                guard,
                input.request,
                submitted.reference,
              ),
              status: "submitted",
              tenantId: input.tenantId,
            });
            if (
              containsSensitiveValue(receipt, new TextEncoder().encode(token))
            )
              throw Error();
            return receipt;
          },
        );
        if (
          result.requestDigest !== requestDigest ||
          result.tenantId !== input.tenantId ||
          result.exchangeId !== input.request.exchangeId ||
          result.provider !== input.request.resource.provider ||
          result.status !== "submitted" ||
          result.brokerMode !== "token-confined-broker" ||
          result.maximumUses !== 1 ||
          result.modelObservedSecret !== false ||
          result.processingMode !== "tool-confined" ||
          !Number.isSafeInteger(result.completedAt) ||
          result.completedAt < input.request.createdAt ||
          result.completedAt >= input.request.expiresAt ||
          result.completedAt > now() ||
          Object.keys(result.assurance).length !== 3 ||
          (result.reference !== undefined &&
            (typeof result.reference !== "string" ||
              !result.reference.trim() ||
              result.reference.length > 512 ||
              /[\u0000-\u001f\u007f]/u.test(result.reference) ||
              (guard !== "synthetic" && guard.projectReference === "omit"))) ||
          result.assurance.approval !== input.request.assurance.approval ||
          result.assurance.credential !== input.request.assurance.credential ||
          result.assurance.execution !== input.request.assurance.execution ||
          Object.keys(result).some(
            (k) =>
              ![
                "assurance",
                "brokerMode",
                "completedAt",
                "exchangeId",
                "maximumUses",
                "modelObservedSecret",
                "processingMode",
                "provider",
                "reference",
                "requestDigest",
                "status",
                "tenantId",
              ].includes(k),
          )
        )
          throw Error();
        return structuredClone(result);
      } catch {
        throw new Error("Token-confined broker operation failed");
      }
    },
  });
};

export const createMemoryTokenConfinedBrokerStore =
  (): TokenConfinedBrokerStore => {
    const records = new Map<
      string,
      TokenConfinedBrokerClaim & {
        reference?: string;
        status: "claimed" | "completed" | "failed" | "revoked";
      }
    >();
    const key = (tenantId: string, exchangeId: string) =>
      `${tenantId.length}:${tenantId}:${exchangeId}`;

    return Object.freeze({
      available: async ({ tenantId, exchangeId }) =>
        !records.has(key(tenantId, exchangeId)),
      claim: async (claim) => {
        const recordKey = key(claim.tenantId, claim.exchangeId);
        const existing = records.get(recordKey);
        if (existing !== undefined)
          return existing.status === "completed"
            ? "completed"
            : existing.status === "revoked"
              ? "revoked"
              : "conflict";
        records.set(recordKey, { ...claim, status: "claimed" });
        return "claimed";
      },
      complete: async ({ exchangeId, reference, tenantId }) => {
        const recordKey = key(tenantId, exchangeId);
        const current = records.get(recordKey);
        if (current?.status !== "claimed") return false;
        records.set(recordKey, {
          ...current,
          ...(reference === undefined ? {} : { reference }),
          status: "completed",
        });
        return true;
      },
      fail: async ({ exchangeId, tenantId }) => {
        const recordKey = key(tenantId, exchangeId);
        const current = records.get(recordKey);
        if (current?.status === "claimed")
          records.set(recordKey, { ...current, status: "failed" });
      },
      revoke: async ({ exchangeId, tenantId }) => {
        const recordKey = key(tenantId, exchangeId);
        const current = records.get(recordKey);
        if (!current) {
          records.set(recordKey, {
            tenantId,
            exchangeId,
            provider: "",
            expiresAt: 0,
            status: "revoked",
          });
          return true;
        }
        if (current.status === "completed") return false;
        records.set(recordKey, { ...current, status: "revoked" });
        return true;
      },
    });
  };
