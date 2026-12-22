type Codec = {
  seal(value: string, context: string): Promise<string>;
  open(value: string, context: string): Promise<string>;
};
const enc = new TextEncoder();
const valid = (name: string) =>
  typeof name === "string" && /^[A-Za-z0-9_-]{1,80}$/.test(name);
const fail = (): never => {
  throw Error("Exchange protection failed");
};
const check = (key: CryptoKey) => {
  if (
    key?.type !== "secret" ||
    key.algorithm.name !== "AES-GCM" ||
    (key.algorithm as AesKeyAlgorithm).length !== 256 ||
    key.extractable ||
    !key.usages.includes("decrypt") ||
    !key.usages.includes("encrypt")
  )
    fail();
  return key;
};
/** Retain previous keys for reads until the final protected record is retired. */
export function createWebCryptoExchangeCodec({
  activeKeyId,
  keys,
}: {
  activeKeyId: string;
  keys: ReadonlyMap<string, CryptoKey>;
}): Codec {
  const ring = new Map(keys);
  if (!valid(activeKeyId) || !ring.has(activeKeyId)) fail();
  for (const [id, key] of ring) {
    if (!valid(id)) fail();
    check(key);
  }
  const params = (id: string, context: string, iv: Uint8Array<ArrayBuffer>) => {
    if (!context || typeof context !== "string" || context.length > 8192)
      fail();
    return {
      name: "AES-GCM",
      iv,
      additionalData: enc.encode(
        JSON.stringify(["exchange.storage.v1", id, context]),
      ),
      tagLength: 128,
    };
  };
  return {
    async seal(value, context) {
      try {
        if (typeof value !== "string" || !value || value.length > 65536) fail();
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const bytes = await crypto.subtle.encrypt(
          params(activeKeyId, context, iv),
          ring.get(activeKeyId)!,
          enc.encode(value),
        );
        return [
          "x1",
          activeKeyId,
          Buffer.from(iv).toString("base64url"),
          Buffer.from(bytes).toString("base64url"),
        ].join(".");
      } catch {
        return fail();
      }
    },
    async open(value, context) {
      try {
        if (typeof value !== "string" || value.length > 400000) fail();
        const parts = value.split(".");
        const [, id = "", nonce = "", data = ""] = parts;
        if (
          parts.length !== 4 ||
          parts[0] !== "x1" ||
          !ring.has(id) ||
          nonce.length !== 16
        )
          fail();
        const decode = (s: string) => {
          const b = Buffer.from(s, "base64url");
          if (b.toString("base64url") !== s) fail();
          return new Uint8Array(b);
        };
        const raw = await crypto.subtle.decrypt(
          params(id, context, decode(nonce)),
          ring.get(id)!,
          decode(data),
        );
        return new TextDecoder("utf-8", {
          fatal: true,
          ignoreBOM: true,
        }).decode(raw);
      } catch {
        return fail();
      }
    },
  };
}
