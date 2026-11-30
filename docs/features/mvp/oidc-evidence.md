# Local OpenID Provider evidence

The provider uses PostgreSQL transactions for registrations, enrollment eligibility, nonce and code consumption, issued subjects, enrollment sessions and the logout queue. Private signing keys and the independent 32-byte derivation secret live in the provider's own volume. An admin publishes a generated key and separately activates it. An active key's public part remains in JWKS until its last issued token expires.

| Command | Observed result |
|---|---|
| `scripts/check ci --phase P6A` | Passed the subject derivation vectors, P6A-14 and the two provider configurations on 2026-11-24. The broker settings are in [the Keycloak fixture](../../../deploy/local/keycloak/README.md). |
| `python3 checks/P6A/flows.py` | Real TLS and PostgreSQL with the stand-alone provider and the test integration. openid-client 6.9.1 performed discovery, initiated the code flow, used PKCE and an ES256 client assertion, validated the nonce and ID-token signature and fetched UserInfo. The independent JOSE verifier also checked the real direct ID token. Code redemption refused another authenticated same-sector client, an altered registered callback, a wrong PKCE verifier and replay. Unregistered redirects, unsupported grants, altered signatures and wrong audiences were rejected. |
| `scripts/check stack --phase P6` | Stand-alone and integrated pending accounts got `account_pending` at the signed token endpoint until operator approval. |
| `scripts/check ci --phase P7` | A native client used both key suites, accepted a DER signature from the P-256 signer, and completed service redirects with its own cookie jar. It refused responses with an unexpected issuer or client ID. Independent processes reused a single integration renewal and recovered after the renewing process was killed. Two direct-token requests proceeded during that lease. |

The two provider configurations also exercised a replacement key, same-sector clients, public subjects, private-key rotation, derivation-secret rotation with restart, service re-registration, a deliberate database collision, and retries to a real TLS logout receiver during an outage. The tests verified the signed device `sid` and account `sub` logout claims. The pinned Keycloak broker used HTTP Basic client authentication. The independent relying party's `private_key_jwt` used the authorization server issuer as its sole audience, per [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html).

## UserInfo credential format

The authorization-code flow issues a signed ID token and a separate 256-bit random bearer. UserInfo looks up the bearer by its digest and checks its expiry. The relying party passes the bearer unchanged. The direct device flow still returns a signed ID token in its RFC 8693 response field named `access_token`. Existing providers upgrading with outstanding credentials retain their original token expiry deadlines.

Both `scripts/check ci --phase P2B` and `scripts/check ci --phase P6A` passed after the format change. Keycloak retained its existing broker configuration. In both persistent configurations, openid-client fetched the full matching UserInfo claims, JOSE rejected the opaque bearer as a JWT, UserInfo rejected an ID token, and the short-lifetime bearer returned HTTP 401 after expiry.

On 2026-11-28, `scripts/check stack --phase P6A` passed with the global request counter removed. The standalone release smoke (`python3 checks/P6A/release_image.py`) built `deploy/Dockerfile`, ran its generic binary against an isolated PostgreSQL and served discovery with the expected issuer before and after a restart. The release image contains the optimized provider and a slim runtime, runs as UID/GID 65532, and keeps its private key directory on a persistent volume.
