# @absolutejs/agent-exchange-oauth-webcrypto

An ES256 DPoP signer backed by WebCrypto. Generated private keys are
non-exportable. Every proof uses a fresh 128-bit `jti`, normalized `htu`, current
`iat`, optional server nonce, and `ath` when an access token is supplied.

Version `0.2.1` uses the canonical-base64url-enforcing `0.3.1` conformance
verifier so alternate compact proof encodings cannot alias the same signature.

## Keep the key across restarts

With no `keyPair`, the signer generates one in memory. Tokens a provider binds
to that key (DPoP-bound refresh tokens) stop working when the process restarts:
the provider answers `invalid_dpop_proof` or `invalid_grant`. Pass a
`keyPair` you keep (a non-exportable key from your key store) for anything that
outlives one process. `@absolutejs/agent-exchange-oauth` 0.4.1 and later count
`invalid_dpop_proof` as refused credentials, so `agent_exchange_oauth` fails at
once when it happens.
