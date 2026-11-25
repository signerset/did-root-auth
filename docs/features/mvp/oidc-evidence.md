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

The local proof currently follows the written MVP rule for signed tokens with the service audience. Its UserInfo endpoint accepts only the digest of an unexpired access credential it issued. The provider rejects an ID token presented there. An access JWT sharing an ID token's issuer, subject, audience and signing key can still satisfy an ordinary relying party's ID-token checks. The current positive interoperability runs do not settle that direction of substitution. Production approval of the credential format and its separation at a relying party remains open.
