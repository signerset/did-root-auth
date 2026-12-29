# did-root-auth — MVP specification

**Local implementation scope, 2026-11-24.** The operator deferred OMATrust admission and its binding checks. The implemented admission path uses trusted issuers. The OMATrust sections retain the design for later work.


Status: first draft for review. Nothing in this repository is implemented yet.
Repository: `signerset/did-root-auth`.
Date: 2026-11-04. Narrowed to the login extension on 2026-11-10 (D14). Signup admission decided on 2026-11-17 (D15). Messaging moved to `did-chat` on 2026-11-21 (D16). Made independent of any one service on 2026-11-22 (D17), when the Matrix integration also moved to `did-chat`. Given a standard OAuth 2.0 and OpenID Connect face for services the same day (D18, reasoning in §4.1). On 2026-11-23 the protocol was named Sign-In with Key (SIWK) and specified normatively in `specs/sign-in-with-key.md`; this spec now records how did-root-auth implements it (D19, D20). On 2026-11-24 SIWK was revised after review, this spec absorbed its differences, and the implementation's choices for SIWK's open issues were recorded and refined (D21–D24, §17.1). The same-day follow-up adopts permanent signup-DID account IDs, private hexadecimal subjects, and response-mode-aware callbacks (D26, D27).
Future direction recorded on 2026-11-21: durable root identities and device delegation (§18); no change to MVP requirements.

## 1. Purpose

did-root-auth lets a device or an agent sign in to a service with a DID-identified key instead of an email address, phone number, password, or third-party login (D17). Each key is identified by a `did:jwk` dID (§5), and every participant, human or agent, has its own account in the service (D2).

That is the only change to the service. did-login checks the device's key and vouches for its account to the service with standard OAuth 2.0 and OpenID Connect tokens, which the service accepts as it would from any identity provider and turns into its own session (§7.12, D18). A service that accepts no standard token connects through an integration instead (§7.1). After sign-in, the device uses the service as usual. Anything the service leaves to clients or operators stays theirs, for example which devices to trust and account recovery (§4).

The project is product-independent. It contains no integration with any particular service and keeps no list of them: each integration, and each service's configuration, lives with the service that uses it. It must not depend on any one product's account system, and it may later be governed by OMA3. The first service is Matrix, connected as specified in did-chat (`signerset/did-chat`), whose first clients are the companion iOS app (`mpas-companions-ios`) and MPAS agents (§15).

This repository contains:

1. **did-login**, a service that lets a device sign in to an account with its dID, with its OAuth 2.0 and OpenID Connect endpoints for services and the integration interface for services that need one (§6, §7).
2. **The client sign-in library**, a Rust library that any client uses to sign did-login requests and renew its token (§9).
3. **A test integration and test clients**, which exercise did-login without any real service, and the integration conformance tests every integration must pass (§16).
4. **Deployment configuration**: a local environment for tests, and what did-login needs from a production deployment (§14).

The Matrix integration, the shared client core, the agent client, the wake gateway, and production deployment are in did-chat (D16, D17).

**Scope of this specification (D14, D17, D20).** The protocol is specified normatively in Sign-In with Key (`specs/sign-in-with-key.md`, "SIWK" below): the OpenID Connect profile services see, and the signed requests agents send. Where this spec and SIWK differ, SIWK governs. Where SIWK leaves an issue open, §17.1 records the conservative choice this implementation makes (D23). This spec records how did-root-auth implements SIWK, and specifies what SIWK leaves to implementations: did-login's endpoints, defaults, and admin API (§7); the integration fallback (§7.1, §7.3, §7.6, §7.11); the client sign-in library (§9); and deployment (§14). It also states the rules that keep invitations separate from signup (§12). How a particular service is integrated is specified with its integration; for Matrix, in did-chat, together with the client core, the agent client, the wake gateway, message handling, and production deployment (D16, D17, §15).

## 2. How to read this spec

Every design statement carries one of these labels, explicitly or through its section heading:

| Label | Meaning |
|---|---|
| **Decided** | Agreed with the product owner. Change only by an explicit new decision. |
| **Verified** | Checked against upstream source at the version named. Re-check when the pin changes. |
| **Proposed** | This spec's design. Open to review; implementation follows it until changed. |
| **Unverified** | A platform capability we depend on but have not yet demonstrated. Do not build user-visible promises on it until it is. |
| **Future work** | Non-normative direction outside the MVP and its acceptance criteria. Requires a separately reviewed protocol profile and implementation plan before implementation. |

The upstream versions checked for the Matrix integration are recorded in did-chat. The implementation pins exact versions (§14.2).

**Operator** means whoever runs a did-login deployment (§14.4), such as a federation member running its own homeserver. An operator manages only the accounts of its own deployment: their signup policy, recovery, the services registered to accept its tokens (§7.12), and its admin API. Operators of other deployments have no say over them.

## 3. Decisions recorded so far

These came out of the design discussion on 2026-11-04 and later reviews, dated where later. They supersede conflicting statements in the original brief and in the iOS specification; §15 lists the resulting handoffs.

| # | Decision |
|---|---|
| D1 | Stay as close to standard Matrix as possible. A device key replaces the password; nothing else in the protocol changes. |
| D2 | Every participant has its own Matrix account. An agent is a separate account linked to its owner only by client conventions, never another device on the owner's account. There is no bot-versus-human account type. |
| D3 | did-root-auth has no dependency on an external account system. Each provider account belongs to its deployment. Integrations choose how they bind the provider identity to local users. |
| D4 | Sign-in uses the RFC 9421 rules from the MPAS HTTP profile, lifted from MPAS's implementation and conformance vectors, under a did-root-auth tag (§6). It is not Web Bot Auth and does not use Cloudflare's library. The tag became `siwk-v1` with D20. |
| D5 | The signed request names the account as well as the key. That different meaning is why did-root-auth has its own tag. |
| D6 | (Amended 2026-12-24) The dID is only a sign-in credential. The earlier "dID signs the Matrix master key" binding is dropped. Matrix's own cross-signing establishes which devices to trust. One exception: for every account, of a person or an agent, the dID's key signs a statement that names the dID, the account's Matrix user ID and its Matrix master public key. The account publishes it in its Matrix profile. Other people's apps use it to check the account and to show its short code (did-chat §8.5). It does not decide which devices to trust, and did-login does not use it. |
| D7 | Key storage and backup on the client, including whether the Matrix account keys go into an iCloud backup, are client decisions and out of scope here. |
| D8 | Approve-after-signup is an operator option. Permissionless signup, when added, is paid with x402 through the same endpoint. The original invite-token default was withdrawn by D12. |
| D9 | (withdrawn 2026-11-21) One monorepo held the services, the client core, and every client package (Swift, Kotlin, npm). Replaced by D16. |
| D10 | The repository and protocol names carry no company name, and "Matrix" appears only as "works with Matrix" (Matrix.org Foundation trademark policy). |
| D11 | (2026-11-09, amended 2026-12-24) RFC 9421 signatures authenticate did-login's account and credential operations: signup, login, authorizing and redeeming device enrollment, removal, and approving a cross-signing reset. Each successful operation that signs a device in yields standard Matrix credentials. Conversations, connection acceptance, and message trust use standard Matrix keys and verification, never dID signatures, except for the account statement in D6. |
| D12 | (2026-11-10, revised 2026-11-17) Signup is not gated by connection invitations. A connection invitation asks two participants to connect and is never permission to create an account. A dID signs up on its own, with whatever admission the operator's signup policy requires (D15). |
| D13 | (2026-11-10, amended 2026-12-24) Participants authenticate each other with did-chat's key check and short code (did-chat §8.3), which replace the emoji or QR code comparison. The result is a standard Matrix cross-signature through matrix-rust-sdk. There is no custom pairing protocol. |
| D14 | (2026-11-10, revised 2026-11-21 and 2026-11-22) This spec is normative for the sign-in protocol. Client behavior (connection and onboarding screens, message handling, wake-up, control messages) is specified separately, in did-chat (D16), which also keeps its research and the iOS handoff. Revised by D20, which moved the normative protocol to `specs/`. |
| D15 | (2026-11-17) The MVP admits a signup in two ways (§7.2): an admission token from a service the operator trusts, such as the app a person has signed in to, which applies its own account controls; or an OMATrust Key Binding attestation that authorizes the dID for authentication. Web Bot Auth domain authorization and paid signup with x402 come later. `open` signup is for development and testing only. |
| D16 | (2026-11-21) Messaging is separated from sign-in. This repository keeps the signature profile, did-login with its MAS and Synapse integration, the client sign-in library, reference clients for tests, and the local environment. `did-chat` (`signerset/did-chat`) holds the shared client core and its Swift and Kotlin packages, the agent client, the wake gateway, client trust and connection conventions, message retention, and production deployment of the homeserver bundle and app-side services. Replaces D9. Revised by D17, which also moved the Matrix integration. |
| D17 | (2026-11-22) did-root-auth is generic: any service can let devices and agents sign in with a dID-identified key instead of an email address, phone number, password, or third-party login. This repository contains no integration with any particular service and keeps no list of them. A service connects through an integration that implements did-login's integration interface (§7.1) and lives with that service. The Matrix integration (MAS sessions, Matrix discovery, the cross-signing reset, Synapse and MAS configuration, and the local Matrix environment) is in did-chat. Where earlier decisions name Matrix, they apply to that integration. Revised by D18, which makes the integration a fallback. |
| D18 | (2026-11-22, identity model revised by D26) did-login presents a standard OAuth 2.0 and OpenID Connect face to services, so a service that already accepts an outside identity provider can accept dID sign-in by configuration, with no code. did-login is an OpenID Provider: a device proves its key with a signed request (§6), and did-login vouches for the account in a standard signed token (§7.12). The service keeps issuing its own sessions, and links its own user to the token's subject. The integration interface (§7.1) stays as a fallback for services that accept no standard token. did-login issues no refresh tokens: a device signs again whenever it needs a provider token; the service's own refresh behavior is separate. The account keeps its original signup DID as its permanent ID (D26), so later authorized replacement keys can reach the same account without services noticing. Where earlier decisions say accounts are the service's (D3) or that a signed operation yields the service's credentials (D11), that now holds only with an integration. The reasoning is in §4.1. Refined by D21: "no code" means no SIWK-specific authentication code; unattended sign-in also needs the service's own flow to allow it. |
| D19 | (2026-11-23) There is no central provider. Anyone can operate a did-login deployment, a service trusts the deployments it configures, and the issuer and subject together name an account. How services register and who may sign up are each deployment's policy: the protocol says what a registration must establish and defines the admission envelope with its `issuer` and `approval` types, without making any one way mandatory, as Google, Apple, and enterprise providers each register clients their own way. |
| D20 | (2026-11-23) The protocol is named Sign-In with Key (SIWK) and specified normatively in one document, `specs/sign-in-with-key.md`, written in kramdown-rfc Markdown so it can be submitted as an Internet-Draft. It has two parts: service to provider, a profile of OpenID Connect that services adopt by configuration; and agent to provider, the signed requests by which a key holder signs up, signs in without a browser or a person, and manages its keys. Approvals are future work there: the provider's admission is specified now; approvals required by a service, by the agent's controller, and for actions are described, with the last two to share one mechanism. Root delegation is future work there too. This spec becomes the implementation spec (§1). The repository keeps its name. The signature tag is `siwk-v1`. Keys stay in `keyid` as `did:jwk` (D4), not in a `Signature-Key` header, which the IETF's HTTP working group declined to adopt in September 2026. Revises D14. |
| D21 | (2026-11-24) SIWK revised after an outside review, architecture unchanged. A relying party needs no SIWK-specific authentication code, but unattended sign-in also needs a service flow with no interactive steps, which each service chooses to provide. Removing a key stops new tokens at once, including for codes issued before; tokens already issued stay valid until they expire, logout works only where a service registered for it and acts on it, and a service's own session lasts as its policy allows, so no immediate end at services is promised. An ID token's `aud` is always the service's `client_id`; the device token request is an optional direct-token profile, and assertions for JWT-bearer grants and token exchange are left open. Nonces are kept until `expires` plus the clock skew. A client's own callback (loopback, private-use scheme, or `https`) is recognized by exact match and read, never requested; every other redirect must be `https`. Root delegation stays future work, with a root as an authority over accounts rather than their identifier, mutual authorization of controller relationships, and disclosure to services only by the controller's choice. Refines D18. |
| D22 | (2026-11-24) A new subject is a new user. No mechanism tells a service that a new `sub` belongs to an existing user, so did-login never changes a registered service's subject type or pairwise sector, and stores each subject it issues rather than recomputing it. When a subject does change (the account moves to another deployment, the deployment is gone, or every key was lost and the account recreated), the link breaks. The only continuity mechanism expected is a future one: a root whose account-key-authorized recovery grant the service verified and recorded beforehand (SIWK §5.3, refined by D24). |
| D23 | (2026-11-24) SIWK's open issues stay open in SIWK. This implementation takes, for each, the conservative choice that a later resolution can extend without breaking what is deployed, and records it in §17.1 against the issue's number, so that it is revisited when the issue closes. |
| D24 | (2026-11-24) Follow-up review: use the conservative OIDC-compliant sector rule (§7.12), rejecting registration changes that would alter a sector and storing pairwise subjects by account and sector. Apply the same applicable URL-to-key binding status checks to every sign-in/token issuance flow; broader OMATrust revocation policy is not settled (O16). Future root authority over an existing account requires a prior signed grant from an authorized account key; disclosure and a root signature alone confer no rights (§18). Prove configuration-only OIDC sign-in with Keycloak early in the plan, before persistence and the full fallback implementation. |
| D25 | (2026-11-24) did-chat numbers its own decisions and open decisions. The numbers in this spec are did-root-auth's alone: it records no decision of did-chat's and reserves no number for one. References to did-chat's numbers name it, as in "did-chat O16". The open decisions that moved there (O2, O5 to O9) kept their numbers, so each number names one decision in one repository; did-chat records the same split as its D1. |
| D26 | (2026-11-24) The account's permanent `account_id` is its original signup key's canonical `did:jwk`, not a separately generated identity. Current enrolled keys and root-authorized replacements may differ from that DID without changing the account or its subjects. The original key has no residual rights after removal, and its account ID is never reassigned. OIDC subjects are private derivations of the permanent account DID, stored once and encoded directly as 64 lowercase hexadecimal characters; even a public subject does not expose the raw DID (§5, §7.12). Root delegation remains future work. |
| D27 | (2026-11-24) Callback recognition follows the service's established response mode: query or fragment, with exact registered callback matching, preservation of existing query parameters, and state validation. Reading a callback never sends a request to it (SIWK §3.6.1.1, §9). |
| D28 | (2026-11-28) did-login has no process-wide request quota. Admission quotas and per-operation concurrency protections still apply. Operators can apply ingress limits at their trusted proxy. |
| D29 | (2026-12-03, scope revised 2026-12-04) Add operator-configured AuthZEN evaluation for new signed signups on the direct path. Defer the optional broker route until a relying party selects and qualifies it. The no-evidence mode in §7.2 requires a positive decision. Existing admission formats remain valid under their configured policies. |
| D30 | (2026-12-26) A device key may be shared by one person's devices through synced storage, such as iCloud Keychain, so that losing a phone does not lose the account. This corrects §5, which allowed only one device per key. No request, token or stored state changes. did-login never knew where a key is kept. A synced key can be copied by whoever gets into that storage, so a client weighs this against a hardware key, which cannot be recovered. |

### 3.1 Differences from SIWK

None outstanding. The differences SIWK -00 introduced, and those of its 2026-11-24 revision (D21, D22, D24, D26, D27), were absorbed into §5, §6, §7.2, §7.4, §7.5, §7.8, §7.10, §7.12, §8, §9, §16, and §18 on 2026-11-24.

## 4. What did-root-auth changes and what it leaves alone

| Password world | did-root-auth |
|---|---|
| Register with a username and password | First signed request with a new key creates the account, if the operator's signup policy admits the key (§7.2) |
| Log in with username and password | Sign a request with the device key; did-login gives the service a standard token for the account (§7.12), or, with an integration, returns the service's session (§7.3) |
| Keep a refresh token to stay logged in | Sign again for a new did-login token. did-login issues no refresh token; a service may issue its own refresh credentials under its session policy. |
| Add a device: type the password on it | A device already signed in to the account authorizes the new device, which then proves it holds its own key (§7.4). A device that already has the account's key from synced storage just signs in (§5). |
| Re-enter the password before a sensitive change, such as resetting Matrix cross-signing | Sign again: through OpenID Connect re-authentication (§7.12), or a signed request to an integration operation (§7.6) |
| Forgot password: reset by email or another login | Lost every key: whatever recovery the operator configured (§7.7). A key in synced storage survives the loss of a device. |
| Remove a device | Stop issuance to its key and notify services; their own session enforcement determines when access ends (§7.5, §7.12) |

A client cannot sign in this way without making did-login requests (§9). Once signed in, it needs nothing else from did-root-auth.

Unchanged and out of scope for did-root-auth's protocol: everything the service does after sign-in. For Matrix, that is room membership, encryption, cross-signing and verification, key backup, push, federation, and every client-server call (did-chat).

Signing in decides only that a device may use the account. Whether the service or its clients trust that device any further stays the service's own (§8). In Matrix, a device that signed in but was never cross-signed has server access and no trusted encryption, exactly as with a stolen password (did-chat).

### 4.1 Why did-login looks like OAuth to services (D18)

**Goal.** did-root-auth is meant for any service that would rather sign devices and agents in with keys than with email addresses, phone numbers, passwords, or third-party logins (D17). Most services that can accept an outside login already accept OAuth 2.0 or OpenID Connect. If did-login speaks those standards, adopting it is configuration in the service, not code in did-login.

**What the integration-only design (D17) got wrong.** In OAuth and OpenID Connect, an identity provider vouches for a user, and the service's own authorization server issues the service's sessions. Google, for example, tells an app "this is user 1234"; the app's own backend creates the session. Through an integration alone, did-login did the opposite: it held an administrator credential for the service and created the service's sessions itself. That reversal caused most of the hard parts:

- did-login held a credential that can create sessions for any account, which made it the most sensitive component of a deployment;
- each service needed code compiled into did-login;
- signup, enrollment, and removal changed two systems with no shared transaction, which needed durable operations and reconciliation (§7.11);
- token renewal revoked earlier tokens, so processes sharing a device needed a renewal lease (§9.3);
- service-shaped fields, such as a username in the service's namespace, reached the generic core.

**The split D18 makes.** did-login vouches; the service issues its own sessions. A device proves its key to did-login with a signed request, which takes the place of a password page. did-login then issues a standard signed token naming the account, and the service accepts it the way it already accepts an outside identity provider. did-login keeps no credential for any service.

**What services already accept.** Checked on 2026-11-22 against vendor documentation, not tested; Keycloak corrected on 2026-11-23:

| How a service accepts an outside login | Examples | Without a browser |
|---|---|---|
| A signed identity token presented directly ("workload identity federation") | AWS STS, Google Cloud workload identity federation, Azure federated credentials, HashiCorp Vault, Kubernetes. The same pattern lets CI jobs sign in to clouds. | Yes |
| A JWT-bearer authorization grant (RFC 7523) or token exchange (RFC 8693) from a trusted issuer | Keycloak (JWT Authorization Grant, supported since 26.6.0), Ory Hydra, PingAM; Auth0 through Custom Token Exchange (Early Access). Identity chaining (`draft-ietf-oauth-identity-chaining`, approved and in the RFC Editor queue) standardizes this pattern across trust domains. | Yes |
| An identity-assertion grant (ID-JAG): an identity provider vouches and the service's authorization server issues its token | IETF draft (`draft-ietf-oauth-identity-assertion-authz-grant`); MCP's Enterprise-Managed Authorization extension; Okta; Keycloak (experimental) | Yes, designed for agents |
| An upstream OpenID Connect login (authorization-code flow) | MAS, GitLab, Grafana, Nextcloud, and most hosted software | Only if the service shows no page of its own |
| None of these | Services with only local accounts | Through an integration (§7.1) |

The first three are how headless software, including agents, is increasingly signed in.

**Revised 2026-11-24 (D21).** did-login's device token request (flow 1, §7.12) issues an ordinary ID token whose `aud` is the service's `client_id`, and never changes `aud` to fit another protocol. It therefore serves the first row only where a service can be configured to accept that audience, which is **Unverified** per service. The second and third rows need an assertion addressed to the service's authorization server, which SIWK leaves open (its open issue 6, §17.1); until it is resolved, did-login does not serve them. The fourth row is flow 2.

**What stays did-root-auth's own.** No OAuth or OpenID standard covers proving a device key to the provider, admitting a signup (§7.2), adding or removing a device (§7.4, §7.5), or delegating from a root identity (§18). These stay as specified, and services never see them. The device's signed requests keep the RFC 9421 profile (D4). This is not unusual: GNAP (RFC 9635), the IETF's newer authorization protocol, also identifies clients by key and proves them with RFC 9421 signatures.

**Why no provider refresh tokens.** A device or agent can sign again with no one present, so did-login issues no refresh token in any flow. The device key is the long-lived credential at did-login, and a removed device gets no new provider token. A service that turns did-login's token into a session of its own decides that session's lifetime and refresh behavior. Choosing not to retain or use a service's refresh token does not invalidate it on the server and supplies no security bound against a compromised client. Removal bounds must come from that service's enforcement (§8); for Matrix, this is specified in did-chat.

**How this keeps the root-key path open.** Services link their own users to the token's subject, which is privately derived from the permanent account DID, never from the current signing key or a username (§5, §8). A future root identity (§18) authorizes new devices inside did-login. When a device is lost, the root authorizes a replacement, did-login issues tokens for the same subject, and the service reaches the same user, for Matrix the same Matrix user, with a new device. The service needs no change and learns about roots only if the controller chooses to disclose one to it (SIWK §5, D21). Revoking the lost device stops did-login from issuing its tokens at once, and services that keep their own sessions are told through OpenID Connect Back-Channel Logout (§7.12); when those sessions end is each service's (D21). Root approval of a new device may itself borrow an OAuth pattern, such as the device authorization grant (RFC 8628), but need not.

**What it costs.**

- did-login holds token-signing keys. Anyone with them could sign in as any account to every service that trusts the deployment. That is the usual risk of an identity provider, and smaller than holding a service's administrator credential, which also reaches the service's administration. The keys are rotated through the published key set and stay inside did-login (§7.12, §14.4).
- A service that keeps its own session after one token stops it only when told, or when the session expires. A five-minute token can start a session that lasts days. did-login sends a logout signal, but whether it arrives and how quickly the service acts are the service's, and are stated per service (D21).
- A service whose sign-in flow has interactive steps of its own, such as a consent or registration screen or email verification, needs a browser unless it can be configured not to. Supporting unattended sign-in is each service's choice (SIWK §2.10.1). That is checked per service; for Matrix, in did-chat.
- Not every service supports the headless grants. MAS supports only the upstream OpenID Connect login today. That decides how well one service fits, not the design.

**Why the integration stays.** Some services accept no outside login at all. For them the integration (§7.1) remains, with its costs, and a deployment may use it alongside registered services.

## 5. Identities and keys

**Implements** SIWK §3.1 (Keys and Identifiers) and §2.4 (Subject Identifiers).

| Item | Scope | Created by | Purpose |
|---|---|---|---|
| Device key and its dID (`did:jwk`, Ed25519 or P-256) | One enrollment: one device, or one person's devices that share the key through synced storage (D30) | The client, before first contact | Signs did-login requests. The client chooses how to keep it: a software key, a software key synced between a person's devices, or a hardware key that never leaves its device. |
| Account ID (`account_id`) | One participant on one did-login deployment | The original signup key's canonical `did:jwk`, recorded at signup | Permanent account name, never reassigned. It stays the same after keys are replaced or the original key is removed. Tokens carry a privately derived opaque `sub`, never this DID directly, for both public and pairwise services (§7.12). |
| Enrollment session ID (`sid`) | One enrolled dID, and for a `pairwise` service one service | did-login, when the dID is enrolled, and derived per `pairwise` service (D21) | Opaque. Names the enrollment in tokens and logout signals without revealing its dID. Devices that share a key have the same one, and for `pairwise` services without linking the account across them (§7.12). |
| did-login's tokens (ID tokens, and in flow 2 an access token for its UserInfo endpoint) | One service, one sign-in | did-login (§7.12) | A signed ID token identifies the authenticated account to the service. An opaque bearer grants access to UserInfo. Both are short-lived. |
| did-login's token-signing keys | One deployment | did-login | Sign its tokens. The public keys are published (§7.10, §7.12). |
| Session token (`access_token`) | One device session | The service, after accepting did-login's token (§7.12), or through an integration (§7.1) | Bearer credential for the service. Its lifetime is the service's, or with an integration §7.3's. |

The service's own keys, such as Matrix device, cross-signing, and room keys, belong to the service and its clients (for Matrix, did-chat).

Rules:

- A key may be actively enrolled in at most one account on a given did-login deployment. An account may have many enrolled dIDs, usually one per device. Its permanent account DID does not itself confer an enrollment. **Decided (D26).**
- `account_id` is the original signup DID, canonicalized as SIWK §3.1 specifies. Enrollment uniqueness and identifier reservations also compare underlying public key material, so different JWK serializations cannot create aliases. The request's `did` names its current signer; it may differ from `account_id`. Access always requires a current enrollment or explicit recovery authority, even for the original key. Retain an account-ID reservation after key removal or account retirement, and reject unauthorized reuse through signup with `account_id_reserved`. **Decided (D26).**
- Each did-login deployment enforces this only for itself. The same dID can hold separate accounts with different deployments, and a request signed for one cannot be replayed to another because it names its `audience` (§6). **Proposed.**
- An account is did-login's own. A service links its own user to the account's subject, never to a dID, a username, or another claim (§8), so a new device, or later a root identity's replacement device (§18), reaches the same user. **Proposed (D18).**
- A different `sub` is a different user to a service. did-login never changes a registered service's subject type or pairwise sector, and stores each pairwise subject by account and sector rather than recomputing it. Services in the same sector receive the same account subject, including a service registered after that subject was first issued. Registration changes that would alter the sector are refused (§7.12), so a service's `sub` for an account never changes while the registration exists (D22, D24, SIWK §2.4). **Decided.**
- Each enrolled dID has one `sid` per service for as long as it is enrolled. With an integration, each dID also maps to exactly one device ID in the service, so the service can keep a device's state, such as a Matrix encryption store, across token renewals. With registered services, keeping a device ID across sign-ins is between the client and the service (for Matrix, did-chat). **Proposed.**
- The device key is separate from any key a product uses for other purposes. In particular, the iOS app's messaging key is not its MPAS approval key (iOS spec §9.8 open key-use decision). **Decided** for the protocol; key protection policy is the client's choice.
- One person's devices may share one device key, for example through iCloud Keychain, so that a new device can sign in without an enrollment (D30). did-login sees one key and one enrollment. It cannot tell those devices apart, and cannot remove only one of them (§7.5). Whoever can read the synced storage can sign in as the account. A key is never shared between two participants, such as a person and an agent. With an integration, devices that share a key would also share one device ID and session, so they need registered services (§7.12).
- Both suites must be accepted by every did-login deployment; neither can be disabled (inherited from the MPAS profile). **Decided.**

## 6. Signature profile

**Implements** SIWK §3.2 (Request Signing). This section records how the profile was derived from MPAS and the gates the port must pass.

**Decided:** reuse the MPAS HTTP profile's authentication rules (`mpas/specs/mpas-profile-http.md` §4.6) with the changes listed below. **Verified:** the reference implementation is `mpas/sdk/protocol/src/lib/rfc9421.ts` and `signature-suites.ts` (TypeScript, Apache-2.0), with fixtures in `mpas/conformance/http-message-signatures/` and the RFC 9421 Appendix B.2.6 known-answer gate in `mpas/sdk/protocol/tests/fixtures/rfc9421-b2.6.json`.

did-root-auth ports these to Rust (§14) and must pass:

1. the RFC 9421 B.2.6 known-answer test;
2. MPAS's own Ed25519 and P-256 fixtures, to prove the port matches the original byte for byte;
3. new did-root-auth fixtures for both suites with the `siwk-v1` tag.

Unchanged from MPAS:

- Covered components exactly `("@method" "@path" "content-digest")`. `@authority` and `@target-uri` are not covered, because TLS-terminating proxies may rewrite `Host`.
- `keyid` is the signer's `did:jwk`. The verification key is decoded from it; nothing is fetched and private key material is rejected.
- `alg` is `ed25519` or `ecdsa-p256-sha256`, matching the key. P-256 signatures are 64-byte raw `R || S`. DER signatures, unknown algorithms, and key/algorithm mismatches are rejected.
- `created`, `expires`, and `nonce` are required. `expires - created` is at most 60 seconds, with configurable clock skew (default 30 seconds).
- `Content-Digest` with `sha-256` is required and checked against the body.
- `audience` is in the outermost body object and must exactly match one of did-login's configured origins. It is bound to the signature through `content-digest`.
- The nonce is claimed atomically after all validation passes and immediately before the state change, and is retained through `expires` plus the largest clock skew configured, the latest time the signature could still be accepted (SIWK §3.2.3, D21). Invalid requests do not consume a nonce.

Changes for did-root-auth:

| Item | MPAS | did-root-auth |
|---|---|---|
| `tag` | `mpas-v1` | `siwk-v1` (D20; a breaking change gets `siwk-v2`) |
| Label | `mpas` | `siwk` (labels carry no meaning; any matching label conforms) |
| Body identity | `did` equals `keyid` | `did` equals `keyid`, **and** the body names the account (`account_id`; at signup, which creates it, nothing or the requested `username`). The server checks the key is enrolled for that account. |
| Enrollment | None; any dID may call | Required for every signed endpoint except signup and enrollment redemption, which are signed by the key being enrolled (§7) |
| Nonce scope | Mutating endpoints | Every signed did-login endpoint, since each one issues a token or changes enrollment. The OAuth endpoints services call (§7.12) are not signed by devices and follow OAuth's own rules. |
| Content type | `application/mpas+json` | `application/json` |
| Error envelope | MPAS envelope | did-root-auth errors (§7.8) |

A verifier selects exactly one `Signature-Input` member tagged `siwk-v1`; members with other tags are ignored. Zero or several `siwk-v1` members are rejected.

**Proposed: proof of possession.** A dID is enrolled in an account only by a request signed with that dID's own key, with `keyid` equal to the body's `did`: signup (§7.2), enrollment redemption (§7.4), and operator recovery (§7.7). No endpoint enrolls a dID because another signer named it. Naming a dID in a request reserves nothing for it and grants it nothing.

The nonce and operation identity have different jobs. The nonce stops one HTTP request from being replayed. A retry of the same operation is a new request with a fresh signature and nonce, and the operation record (§7.11) makes the retry resume instead of creating anything twice.

These signatures authenticate only did-login operations (D11), including token renewal and device management after sign-in. Calls to the service after sign-in use its session token, not dID signatures.

## 7. did-login

did-login is an HTTP service. It verifies signed requests, keeps accounts and the dID-to-account records, applies the operator's signup policy, and vouches for accounts to services. Clients never reach a service's admin APIs during sign-in; after sign-in they call the service directly with the service's own token.

### 7.1 Integration interface

**Proposed (D18).** A service connects to did-login in one of two ways:

1. **As a registered service (preferred).** The operator registers the service as an OAuth client of did-login (§7.9), and the service accepts did-login's standard tokens (§7.12) as it accepts any outside identity provider. No code is written, and did-login holds no credential for the service.
2. **Through an integration (fallback),** for a service that accepts no standard token. The rest of this section specifies it.

A deployment may serve any number of registered services and at most one integration. Signup (§7.2), adding and removing devices (§7.4, §7.5), recovery (§7.7), and admin (§7.9) are the same either way; only how the service learns of the account differs.

**Proposed (D17).** An integration connects did-login to one service. It is a Rust crate that implements did-login's integration interface and is compiled into did-login. The service's project, not this repository, writes it and builds the resulting did-login image. A service not written in Rust could later be served by an integration that calls it over HTTP; that is not in the MVP.

did-login's core holds signature verification (§6), admission (§7.2), the enrollment records and their lifecycle (§7.2–§7.5, §7.7), and durable operations (§7.11). Delegation from a durable root identity (§18) would also belong to the core. The core calls the integration to:

- check that a username is available, create an account, and find an account by username;
- create a session for a new device, which returns a device ID and a session token, and find a device's session;
- regenerate a session's token with a given expiry, which revokes the previous token;
- revoke a session and remove its device;
- lock, unlock, and deactivate an account, and report an account's state;
- optionally, serve discovery (§7.10) and add operations a device performs with its key (§7.6).

Every operation must be safe to repeat, and the lookups must find what an earlier call created even if its response was lost, so that durable operations can resume (§7.11). The core treats account and device identifiers as opaque, never stores session tokens, and uses no type of any particular service.

The integration holds whatever credential its service requires for this, for Matrix's fallback the MAS admin credential. That credential can mint sessions for any account, so with an integration did-login is the most sensitive component of a deployment and must be small, isolated, and audited (§14.4). Avoiding that is the main reason the integration is the fallback (§4.1).

Every integration must pass did-root-auth's integration conformance tests (§16). A test integration in this repository, deliberately unlike any real service, runs did-login's own tests. Matrix connects as a registered service through MAS's upstream login, with an integration that maps an account to a MAS user and a session to a MAS personal session as its fallback; both are specified in did-chat (`docs/features/mvp/spec.md` §13 there).

### 7.2 Signup

**Implements** SIWK §3.4 (Signup). `omatrust`, `web-bot-auth`, and `x402` are admission types SIWK leaves to other specifications; until they have their own, they are specified here.

`POST /did-root-auth/v1/register`, signed by the new device key. **Proposed** body:

```json
{
  "version": "1",
  "type": "RegisterRequest",
  "audience": "https://login.example.org",
  "did": "did:jwk:…",
  "username": "alice",
  "device_display_name": "Alice's iPhone",
  "admission": { "type": "issuer", "token": "eyJ…" }
}
```

`username` is optional. With an integration it is the account name to create in the service, reserved and unique there (§7.11). Without one, did-login keeps it only as the account's suggested name, released to services as the `preferred_username` claim (§7.12); it is not unique, and services must not identify a user by it (§8).

The server:

1. Validates the signature profile (§6), except that the dID need not be enrolled yet. The key being registered signs the request, which proves the caller holds it.
2. If this dID is already actively enrolled on this server: when `username` is absent or is that account's username, returns the account's signup result (step 6) without creating anything; otherwise rejects with `key_already_enrolled`. Signup is idempotent per dID and username, so a client that lost the response can retry with a new signature, but cannot get an account it did not ask for.
3. If a signup operation for this dID is in progress (§7.11), resumes it. A retry that names a different username is rejected with `operation_conflict`. Steps 2 and 3 come before the signup policy, so a retry never needs a new admission.
4. Otherwise rejects with `account_id_reserved` if the signup key's canonical DID was already reserved as an account ID, including an abandoned or retired account. It applies the signup policy (below); on refusal, returns its error and creates nothing. Claims the nonce and uses the admission: a single-use admission token is consumed, and the signup counts against its issuer's or subject's limit. Without an integration, it atomically reserves `account_id` as the signup key's canonical DID, creates that account and the active enrollment with a new enrollment ID from which each service's `sid` is derived (§5), and records what admitted the account (the mode, and the issuer and its `ref`, or the OMATrust subject and attestations), then goes to step 6. With an integration, it first checks through the integration that the username is available, and the transaction instead records a signup operation that reserves the account DID and username and allocates the device ID. The nonce claim, admission accounting, identifier reservation, and local account or operation creation are one database transaction. A concurrent attempt cannot reserve the same account DID twice.
5. With an integration: has it create the account and the device's session, recording each result as it arrives (§7.11). Then, in one transaction, marks the enrollment active, records what admitted the account, and completes the operation.
6. Returns `account_id` and `account_status`: `active`, or in `approval` mode `pending` with an `approval_code` (SIWK §3.4). With an integration, it also returns the service's `user_id`, `device_id`, `access_token`, and `expires_in` (as §7.3). Without one, the device then gets tokens for services through §7.12.

The client then uses the service as usual; for Matrix, it uploads device keys and sets up cross-signing (did-chat).

**Signup policy.** **Decided (D12, D15):** a connection invitation (§12.1) is never a signup credential, and every new signup outside development must satisfy an admission policy. SIWK permits provider-side evaluation without a request admission member. **Proposed:** the policy is a deployment setting with interchangeable modes, so adding a mode later does not change the endpoint. An operator may enable more than one. When the client supplies evidence or requests approval, its `admission.type` selects that procedure. The operator selects provider-side evaluation.

| Signup policy | Admits a request when | Status |
|---|---|---|
| `issuer` | `token` is a valid, unused admission token from a service the operator trusts | MVP (D15) |
| `omatrust` | `key_binding` names an active OMATrust Key Binding that authorizes this dID for authentication, and its subject meets the operator's policy | MVP (D15) |
| `approval` | Always creates the account `pending` and returns an `approval_code`, which the device shows. An operator activates it after matching the code (SIWK §3.4.3). | MVP. With registered services, a pending account gets no token, so it needs nothing from the service. With an integration, only one whose lock rejects the account's existing session tokens (§16); for Matrix's fallback, did-chat's open decision O7 |
| `web-bot-auth` | A domain the operator accepts lists the dID's key in its Web Bot Auth key directory | Later |
| `x402` | `payment` carries a valid x402 payment for this signup | Later |
| External decision | A verified new key is permitted by the configured decision service (below) | Implemented (D29). The operator enables evaluation. Clients omit `admission`. |
| `open` | Always. Needs no `admission`. | Development and testing only |

A mode decides only whether an account may be created. It never reserves a dID or an account for anyone. did-login records on the account what admitted it, so an operator can find and lock every account a given issuer reference or subject admitted (§7.9).

**External decision (D29).** Configure an HTTPS policy decision point, the provider's own issuer identifier and a registered service signing key. The MVP evaluation-only configuration accepts a signed signup without `admission` and advertises an empty list of request admission types. Reject an unsolicited admission object. Reject ambiguous configuration combining evaluation with another signup mode at startup until composition semantics are specified. Existing issuer and operator approval deployments retain their behavior. The OMATrust verifier and evidence forwarding remain deferred. A future verifier can implement the same decision interface.

After verifying possession and resolving existing operations and reserved account IDs, send one [AuthZEN Access Evaluation](https://openid.net/specs/authorization-api-1_0-final.html) for a new operation. The application's vocabulary is `subject.type=did`, `subject.id=<canonical signup DID>`, `action.name=signup`, `resource.type=siwk-provider`, and `resource.id=<this provider's exact issuer>`. Omit context. POST JSON to the configured evaluation URL. The service authentication profile uses HTTPS and [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) over `@method`, `@target-uri`, and a verified SHA-256 `content-digest`, in that order. Use the registered service key's public did:jwk as keyid, signed created/expires (maximum 60 seconds) and the application tag `authzen-evaluation-v1`. Use Ed25519 or P-256 with RFC 9421 algorithm encodings. Do not send the agent's signature, any user token, or an inter-service bearer secret. Trust the configured HTTPS destination, with no redirects. The exact target binds the decision-service audience independently of the provider named in the JSON.

Only a valid HTTP 200 evaluation response with boolean `decision: true` permits creation. False gives `signup_closed`. HTTP/authentication failure, malformed response, timeout and outage fail closed as `upstream_unavailable`. Apply a bounded timeout, no cached grants and no alternate mode on failure. Reject duplicate/ambiguous decision fields. An ordinary denial discloses no membership or role. Release the database connection and per-DID lock before calling the evaluator. Bound concurrent decisions and the database work of signed signup requests separately from login. An occupied decision slot for the same DID yields `operation_in_progress`; exhaustion by other DIDs yields `upstream_unavailable`. A completed decision waits for brief per-DID contention within the database lock timeout. On lock timeout release only its own live ticket and return `operation_in_progress`. After reacquiring the lock, validate ownership of the decision, enrollment, account reservation and replay state before consuming a positive result. Interrupted evaluations expire and can be retried. The provider does not relay the evaluator’s rate-limit delay. Recheck uniqueness and earlier operations under the existing transaction rules. Persist the decision-service identifier, policy/action and time with the admitted account or durable signup operation, without recording request signatures. A retry of a recorded successful operation returns or resumes its outcome without a second grant. Provider-side evaluation alone never locks an existing account.

The implementation allows eight evaluation-mode signup handlers per process and four outstanding evaluation leases per provider database. Each lease lasts 15 seconds, longer than the five-second HTTP timeout. An expired lease is reusable without maintenance. Cleanup of a cancelled operation clears the applicant identifier. A finishing request must own the current lease before using its result. The consuming deployment sets a separate PostgreSQL role budget with space for existing sign-in and its other services.

**Admission tokens (`issuer`).** **Proposed.** A service the operator trusts, such as the backend of an app people sign in to, issues an admission token after applying its own account controls. did-login learns nothing else about that service, so did-root-auth does not depend on its account system (D3). The operator configures each trusted issuer with an identifier, its public keys, and a signup limit.

- The token is a compact JWS with header `typ` `siwk-admission+jwt`, signed with `EdDSA` (Ed25519) or `ES256` by one of the issuer's configured keys (SIWK §3.4.2).
- Claims: `iss`, the configured issuer identifier; `aud`, equal to the request's `audience`; `jti`, unique per issuer; `iat` and `exp`, at most the configured maximum lifetime apart (default 10 minutes); optionally `sub`, which must then equal the body's `did`; optionally `ref`, an opaque reference to the issuer's own user, recorded with the account.
- A token admits one signup. It is consumed when the signup operation is recorded (§7.11), so a retry by the same dID resumes that operation, and any other dID gets `admission_invalid`.
- An issuer that knows the dID sets `sub`, for example the app issuing a token for its own device key. A token issued before the dID exists, for example for an agent a person invites, omits `sub` and is a bearer secret until it expires, like an unbound enrollment code (§7.4).

**OMATrust Key Binding (`omatrust`).** **Proposed.** `admission` is `{"type": "omatrust", "key_binding": "<attestation UID>", "controller_witness": "<attestation UID>"}`. did-login reads both attestations from the Ethereum Attestation Service (EAS) contract on the OMAChain network the operator configures. It needs no indexer, and it fetches nothing from the subject's domain. It admits the request only if:

- `key_binding` is an attestation of the Key Binding schema (OMATrust reputation specification §6.2) within its effective and expiry times; for a URL-to-key binding, it is not revoked under the settled binding semantics (O16);
- its `keyId` is the request's `did` after canonicalization, and its `publicKeyJwk`, if present, is the dID's key;
- its `keyPurpose` includes `authentication`;
- its proofs are valid under the OMATrust proof specification, with `proofPurpose` `shared-control`;
- its subject uses a DID method the operator allows (default `did:web`), is not blocked, and is below its signup limit;
- `controller_witness` is a Controller Witness attestation (OMATrust reputation specification §6.3) from a witness the operator accepts, whose `subject` is the Key Binding's subject and whose `controller` is the Key Binding's attester. This is OMATrust's "Intermediate" trust level, the default minimum (O11).

did-login records the subject and both attestation UIDs on the account. Revocation is settled only for URL-to-key bindings; this section does not establish revocation semantics for other OMATrust relationships or attestations (O16). For an enrollment admitted by such a binding, a common status check reads the binding again when its configured re-check interval is due (proposed default 24 hours, O10). This check runs before issuing an integration session at `/login`, a direct token at `/token`, an authorization code at `/authorize`, or tokens at authorization-code redemption (§7.12), including deployments with no integration. The interval and status are shared across flows, so switching endpoints does not bypass a due check. Completed signup and enrollment retries that return or regenerate integration credentials perform the same account-state, active-enrollment, and applicable due binding checks immediately before issuance. The original admission remains consumed (operator clarification, 2026-11-24).

If that binding has been revoked or has expired, did-login removes the affected dID's enrollment (§7.5). Signed sign-in requests fail with `key_not_enrolled`; code redemption fails with `invalid_grant`, including for a code issued before the binding check removed the enrollment. An agent replacing its key therefore enrolls the new key (§7.4) before revoking the old binding. Cache and outage behavior for these re-checks still needs an explicit decision (O16). Do not infer revocation of other accounts, keys, or controller relationships from this binding's revocation.

A Key Binding is public and permanent: it links the dID to its subject on-chain. This mode suits keys whose link to an organization may be public, such as that organization's agents. People's device keys use `issuer`. did-root-auth never asks for a service account or server in an attestation.

If OMAChain cannot be reached, the signup fails with `upstream_unavailable` and creates nothing.

**Unverified:**
- that did-login can verify each Key Binding proof type (`pop-jws`, `pop-eip712`, `tx-encoded-value`) in Rust. Which proof types the MVP accepts is open decision O12;
- that in the Key Bindings OMATrust's portal publishes, the Controller Witness's `controller` is the Key Binding's attester (§15).

**Web Bot Auth domain authorization (later).** The signed body names a domain. did-login reads that domain's Web Bot Auth key directory (`/.well-known/http-message-signatures-directory`) and admits the request if the dID's key is listed and the operator accepts the domain. Because did-login holds its token-signing keys (§7.12) and any integration's credential (§7.1), the directory is fetched by an isolated component that reaches only public addresses. A domain proves control, not who operates it, so the operator keeps per-domain limits and a blocklist, and counts each free subdomain host (such as `github.io`) as one domain. The IETF drafts are not yet stable.

**Paid signup (later, Decided shape).** If no other enabled mode admits the request and `x402` is enabled, the server returns `402 Payment Required` with x402 payment requirements. The client pays and calls the same endpoint again with an `admission` of type `x402` carrying the payment proof in `payment`. Requirements:

- The payment proof is inside the signed body, so it is covered by the signature, and the payment must name the dID it pays for. A captured proof cannot admit a different key.
- The server records which payment created which account. A retry with an already-redeemed proof returns that same account instead of failing or charging again.
- Only account creation is paid. Sign-in and token renewal are not.

### 7.3 Login and token renewal

**Proposed (D18):** this endpoint is for a deployment with an integration (§7.1). For registered services, a device gets tokens through §7.12 instead, and a deployment without an integration answers this endpoint with `invalid_request`.

`POST /did-root-auth/v1/login`, signed by an enrolled device key. Body: `version`, `type: "LoginRequest"`, `audience`, `did`, `account_id`.

The server checks that the dID is actively enrolled for that `account_id` (an enrollment being added or removed does not qualify, §7.11), that the account is active and not locked, and performs any due binding status check (§7.2), then regenerates the dID's session token. It returns `account_id`, the service's `user_id`, `device_id`, `access_token`, and `expires_in`.

Each login revokes the previous token for that device, so processes sharing one device must coordinate renewal (§9.3).

**Proposed** token lifetime: 15 minutes by default, configurable per deployment. Clients renew shortly before expiry, or when the service rejects the token, by signing a new login request; for Matrix, after an `M_UNKNOWN_TOKEN` error (did-chat).

Signing must work without user interaction wherever the client renews tokens in the background, such as the iOS Notification Service Extension. That is a constraint on the client's key protection policy, not on the protocol.

### 7.4 Adding a device

**Implements** SIWK §3.7 (Adding a Device) and §3.10 (Retries).

**Proposed.** Adding a device takes two signed requests, so the new device proves it holds its key before anything is created for it.

1. **Authorize:** `POST /did-root-auth/v1/keys/authorize`, signed by a dID already enrolled for the account. Body: `version`, `type: "KeyAuthorizationRequest"`, `audience`, `did` (the signer), `account_id`, and optionally `new_did` and `device_display_name`. Returns a one-time `enrollment_code` of at least 128 random bits and its expiry (default 10 minutes). If `new_did` is given, only that dID can redeem the code.
2. **Enroll:** `POST /did-root-auth/v1/keys/enroll`, signed by the new device's key. Body: `version`, `type: "KeyEnrollmentRequest"`, `audience`, `did` (the new dID), `account_id`, `enrollment_code`, and an optional `device_display_name`. Returns the sign-in result, the same as signup's (§7.2 step 6).

After validating the signature profile (§6), except that the dID need not be enrolled yet, the server handles `/keys/enroll` in this order:

1. **Retry.** It looks for an enrollment operation (§7.11) for this dID, `account_id`, and code. If one exists, the request is a retry, and the code and dID checks of the next step do not apply. An operation in progress resumes. A completed operation whose enrollment is still active returns the sign-in result without creating anything. A retry never reactivates an enrollment: if the enrollment was removed after it completed, or the operation was abandoned, the retry fails with `enrollment_code_invalid`. If an operation for this dID is in progress with another account or code, the request fails with `operation_conflict`.
2. **New operation.** Otherwise it checks that the code is valid, unexpired, unused, and issued for that `account_id` (and for this dID, if bound), and that the dID is not enrolled anywhere on the server. It then records and runs the enrollment operation (§7.11). Recording the operation uses the code, so no other dID can redeem it.

The service then treats it as another device of the account; for Matrix, standard verification cross-signs it (did-chat).

An authorization reserves nothing. It does not enroll, block, or grant anything to a dID it names: that dID can still sign up or be enrolled elsewhere independently, after which the code can no longer be redeemed (`key_already_enrolled`). Unredeemed codes expire.

How the code reaches the new device (QR code, copy and paste) is a client decision. An unbound code is a bearer secret until it expires; binding it to `new_did`, when the existing device knows it, removes that risk.

A device that already has an enrolled key from synced storage needs none of this. It signs in with that key (§5).

Adding a device is only for one participant's own devices. Connecting two participants, such as an owner and an agent, never enrolls one participant's dID in the other's account. It is a connection between two accounts (D2, §12).

### 7.5 Removing a device

**Implements** SIWK §3.8 (Removing a Device) and §2.8 (Ending Sign-In).

`POST /did-root-auth/v1/keys/remove`, signed by any enrolled dID of the account, including the one being removed. Body: `version`, `type: "KeyRemovalRequest"`, `audience`, `did`, `account_id`, `remove_did`. It responds `200` with an empty JSON object. The server first marks the enrollment as being removed, so sign-in with that dID fails at once, through every flow, including redeeming an authorization code issued to it before the removal (D21). With registered services it ends the enrollment's `sid`: no token is issued for it again, and every registered service with a back-channel logout endpoint is sent a logout for it (§7.12). With an integration it also has the integration revoke the session and remove the device, finishing through reconciliation if interrupted (§7.11). A removed dID cannot sign in again unless it is enrolled again.

This removes a key, not one piece of hardware. If several devices share the key, all of them lose sign-in. To end only one of them, the person signs that device out at the service; it can sign in again for as long as it has the key.

Removing a device changes no trust the service keeps itself, such as Matrix cross-signing (did-chat).

### 7.6 Integration operations

**Proposed (D17).** An integration may add operations that a device performs with its key, beyond those of §7.2–§7.5. Matrix's fallback approval of a cross-signing reset is one (did-chat): the key equivalent of re-entering a password before a sensitive change. A registered service that wants the same asks for OpenID Connect re-authentication instead (`prompt=login` or `max_age`), which the device answers with a fresh signature (§7.12).

Each is a `POST` under `/did-root-auth/v1/`, at a path the integration names that does not collide with did-login's own, signed by a dID enrolled for the account, with `version`, a `type` the integration names for the operation, `audience`, `did`, and `account_id` in the body, as in every signed request (SIWK §3.2.2). did-login checks the signature profile (§6), that `type` is the one the path takes, the enrollment, and the account's state, and claims the nonce, before passing the request to the integration. A request that fails these checks never reaches the integration.

### 7.7 Recovery when every key is lost

**Implements** SIWK §3.9 (Recovery).

This is for an account whose keys are all gone. If a device is lost but its key is in synced storage, a new device signs in with that key, and the operator does nothing.

**Decided:** recovery is an operator decision. did-root-auth provides the mechanisms; it does not choose for operators.

- An operator can issue an enrollment code for an account through did-login's admin API after verifying the person by its own means. The new device redeems it with `/keys/enroll`, signed by its own key (§7.4), so even an operator never enrolls a key that nobody has shown it holds.
- An integration may accept the service's own login, such as email or a registered upstream identity provider, as authorization to issue an enrollment code; for Matrix, a MAS browser session (did-chat). **Proposed for a later milestone.**
- Without either, the person starts a new account.

Recovering what the client kept, such as the Matrix account and room keys behind message history, is a client decision (D7).

### 7.8 Errors

**Implements** SIWK §3.11 (Errors). `username_taken` and `payment_required` are did-login's own: the first only with an integration, the second for the later `x402` admission type.

**Proposed:** JSON errors of the form `{"error": "<code>", "error_description": "…"}`, where `error_description` is optional text for developers (SIWK §3.11), with:

| HTTP | `error` | Meaning |
|---|---|---|
| 400 | `invalid_request` | Malformed body, missing field, wrong `type` for the endpoint, or unsupported `version` |
| 401 | `signature_missing`, `signature_invalid`, `signature_expired`, `digest_mismatch`, `algorithm_mismatch` | The request signature failed (§6) |
| 401 | `replay` | The nonce was already claimed |
| 403 | `audience_mismatch` | `audience` is not one of did-login's origins |
| 403 | `identity_mismatch` | Body `did` differs from `keyid` |
| 403 | `key_not_enrolled` | The dID is not actively enrolled for `account_id`, including while it is being added or removed |
| 403 | `enrollment_code_invalid` | The enrollment code is unknown, expired, used, or issued for another account or dID |
| 403 | `client_unknown` | `client_id` is not a registered service, or the service is not registered for this flow (§7.12) |
| 403 | `authorization_request_invalid` | The authorization request named in a signed completion is unknown, expired, or already completed (§7.12) |
| 403 | `admission_invalid` | The admission does not admit this request: malformed, from an issuer or witness the operator does not accept, badly signed, for another audience or dID, expired, already used by another dID, a revoked or non-matching Key Binding, or a blocked subject or one below the required trust level |
| 403 | `account_locked`, `account_pending`, `account_deactivated` | The account cannot sign in |
| 403 | `signup_closed` | No enabled signup mode admits the request, and payment is not offered |
| 402 | `payment_required` | Paid signup (later, §7.2) is available; carries x402 requirements |
| 409 | `username_taken` | The username already exists in the service |
| 409 | `key_already_enrolled` | The dID is already enrolled on this server, in another account or under another username than the request names |
| 409 | `account_id_reserved` | The signup key's canonical DID already names an account or retained identifier reservation, with no active enrollment or resumable signup allowing this request to return that account |
| 409 | `operation_in_progress` | Another request for the same operation is running (§7.11). Includes `Retry-After`; retry with a new signature. |
| 409 | `operation_conflict` | A retry names different parameters from the operation already in progress, for example another username |
| 429 | `admission_limit_reached` | The issuer or OMATrust subject has reached its signup limit |
| 503 | `upstream_unavailable` | The service, through its integration, or OMAChain unavailable; safe to retry with a new signature, which resumes the same operation (§7.11) |

The OAuth endpoints that services and their redirects reach (§7.12) answer with standard OAuth and OpenID Connect errors (RFC 6749 §4.1.2.1 and §5.2, OpenID Connect Core §3.1.2.6), not this envelope.

### 7.9 Admin API

Operator-only, authenticated separately from user signatures, and served on its own listener, never on the public routes of the client endpoints (§14.4). **Proposed** operations: unlock pending accounts; issue an enrollment code for an account (recovery, §7.7) or remove a dID; lock or deactivate an account; list an account's enrolled dIDs and what admitted it; configure trusted admission issuers, accepted witnesses, and signup limits; block or unblock an OMATrust subject; find, and lock, every account admitted by a given issuer reference or subject; list operations that have not completed and trigger their reconciliation (§7.11); register, change, and remove services as OAuth clients, and add, retire, and rotate did-login's token-signing keys (§7.12).

### 7.10 Discovery

**Implements** SIWK §2.1 (Provider Metadata) and §3.3 (Finding the Provider).

**Proposed.** Each service decides how its clients find did-login; for Matrix, through the homeserver's `/.well-known/matrix/client` file (did-chat). Whatever the mechanism, it yields did-login's `base_url`, and the `audience` a client signs is that URL's origin. A client must not let a link, such as a connection invitation, or a remote server's discovery replace a service the user already trusts.

**Proposed (D18).** For services, did-login also publishes standard OpenID Connect discovery at `<base_url origin>/.well-known/openid-configuration`, and its token-signing public keys at the `jwks_uri` it names. Its issuer identifier (`iss`) is the same origin a device signs as `audience`. The discovery document also carries SIWK's metadata parameters (SIWK §2.1), which name did-login's signed endpoints. Their paths under `/did-root-auth/v1/` are did-login's own choice; clients read them from discovery, never from fixed paths (§9).

### 7.11 Durable operations

**Proposed.** With an integration, signup, enrollment, and removal each change did-login's database and, through the integration, the service. The two share no transaction, so did-login records each change as a durable operation and records every upstream result before taking the next step.

**Proposed (D18).** Without an integration, nothing outside did-login changes. Each operation is still recorded and found as below, so a retry returns the earlier result, but it completes in the transaction that records it: the intermediate states, lost upstream responses, and reconciliation do not arise, and removal sends its logout signals afterwards (§7.12).

| Operation | Identified by | States |
|---|---|---|
| Signup | the new dID | `reserved` → `account_created` → `session_created` → `completed`, or `abandoned` |
| Enrollment | the new dID, account, and enrollment code | `reserved` → `session_created` → `completed`, or `abandoned` |
| Removal | the removed dID | `revoking` → `session_revoked` → `device_removed` → `completed` |

Uniqueness, enforced by did-login's database:

- A dID has at most one active or in-progress enrollment on the server.
- A username has at most one in-progress signup, and no signup starts for a username the service already has.
- A device ID belongs to one enrollment. It is allocated when the operation starts and reused by every retry.
- An enrollment code is consumed once.
- An admission token (issuer and `jti`) is consumed once.

Rules:

- **Retries.** An operation is found by what identifies it (the table above), not by the request. A retry is a new request with a fresh signature and nonce (§6). did-login looks for the operation before applying checks meant only for new operations, such as an unused enrollment code (§7.4). A retry resumes the operation from its last recorded state with the same username and device ID. A completed operation is never run again: a retry returns its result only while the enrollment it created is still active, so a retry never reactivates a removed enrollment.
- **One request at a time.** did-login holds a per-dID lock while advancing an operation. A concurrent request for the same dID gets `operation_in_progress`.
- **Lost upstream responses.** Before repeating a step, did-login checks whether it already happened: it asks the integration for the account by the reserved username and for the session by device. An account or session found this way is adopted only if no other enrollment references it. To keep this safe, no other sign-up path of the service may create accounts (§8).
- **Tokens.** did-login never stores access tokens. If a token was lost, for example by a crash after the session was created, did-login regenerates the session's token, which revokes the lost one (§7.1).
- **Fail closed.** Login returns tokens only for active enrollments. An operation that has not completed returns no token to anyone, and a removal blocks sign-in as soon as it starts.
- **Reconciliation.** A background job finds operations that have not moved for a configured time (default 15 minutes). It completes removals. It leaves signups and enrollments for the client's retry until they expire (default 24 hours), then abandons them: it revokes any session and locks any account it created. The admission token stays used. Whether the username becomes available again depends on the service; for Matrix it never does (did-chat).

### 7.12 Tokens for services (OAuth 2.0 and OpenID Connect)

**Implements** SIWK §2 (Service to Provider), §3.5 (Getting a Token for a Service), and §3.6 (Completing an Authorization Request).

**Proposed (D18).** did-login is an OpenID Provider (OpenID Connect Core 1.0). Its issuer identifier is the origin of its `base_url` (§7.10). The reasoning is in §4.1.

**Registered services.** The operator registers each service as an OAuth client through the admin API (§7.9). A registration holds:

- `client_id`;
- how the service authenticates at the token endpoint: `private_key_jwt` with public keys the operator configures (preferred), or a client secret (`client_secret_basic`);
- the flows it may use: the device token request, the authorization-code flow, or both;
- for the authorization-code flow, its exact redirect URIs;
- the signing algorithm: `RS256` by default, because OpenID Connect requires every provider to offer it and some services accept nothing else, or `ES256`;
- the subject type: `pairwise` (the default, §17.1), where `sub` is stable for the account and sector and differs across sectors (OpenID Connect Core §8.1), or `public`, where the account has one opaque subject shared across public-subject services. Neither form exposes the account DID. For the authorization-code flow, a `pairwise` registration uses the host of its registered redirect URIs as its sector; all those URIs must have the same host. The MVP does not support `sector_identifier_uri`, so it rejects pairwise registrations for that flow with multiple redirect hosts or no redirect host. A service registered only for flow 1 uses its `client_id` as its sector (§17.1). Neither subject type nor sector may change while the registration exists: updates to redirect URIs or enabled flows that would change the sector are rejected. Redirect updates within the same host are allowed, with exact URI registration still required. Issued pairwise subjects are stored by account and sector, shared by registrations in that sector, and never recomputed (D22, D24, D26);
- the token lifetime: default 5 minutes, at most 15 (O3);
- a back-channel logout URI, optional unless the deployment's setting requires one (§17.1).

There is no `aud` setting: each ID token and back-channel logout token uses the service's `client_id` as its `aud` (D21).

Registration is operator configuration. did-login fetches nothing from a service, and dynamic client registration (RFC 7591) is not in the MVP.

**Subject generation (D26).** At first issuance, derive `sub` with HMAC-SHA-256 under a dedicated, randomly generated 256-bit provider secret, separate from token-signing keys. The input is the UTF-8 JSON Canonicalization Scheme (RFC 8785) encoding of `["siwk-sub-v1", "pairwise", sector, account_id]` for a pairwise subject, or `["siwk-sub-v1", "public", account_id]` for a public subject. Encode the 32 output bytes directly as 64 lowercase hexadecimal characters; never lowercase a DID or an existing subject. Domain separation keeps public and pairwise derivations distinct, and the secret prevents services from testing known DIDs against subjects.

A deployment can move hosts by keeping the public issuer, sector, registrations and durable state. A renamed issuer is a separate OIDC identity namespace. Moving callback hosts requires an explicit migration or future standard sector-identifier support. Client key custody and the choice of an enrolled key for management are client policy. A synced signup key and a device-bound signer have identical authority while enrolled.

Store the value once, by account and sector for pairwise subjects and by account for public subjects. Reuse it across device replacement, derivation-secret rotation, service deletion and re-registration in the same sector, and new clients in that sector. Enforce uniqueness between accounts within each subject namespace; a collision must fail issuance and be reported, never attach two accounts to one subject. Retain issued mappings or tombstones when accounts or registrations are retired. Backups preserve account-ID reservations, subject mappings, and the derivation secret. The same account DID at a different provider is still a different OIDC identity unless an explicit continuity mechanism authorizes relinking (SIWK §5.3).

**ID tokens.** Each ID token is a JWT signed with one of its keys, named in `kid`, with these claims:

- `iss`, `sub` (by the service's subject type), `aud` (the service's `client_id`), `iat`, `exp`, and `jti`;
- `auth_time`: when the device signed;
- `amr`: `["pop"]`, proof of possession of a key, registered by OpenID Connect EAP ACR Values 1.0. RFC 8176's `hwk` and `swk` would need an attestation to tell hardware keys from software keys;
- `sid`: the enrollment session ID, for a `pairwise` service the one derived for it (§5);
- `preferred_username`: the account's suggested name (§7.2), if it has one and the service asked for the `profile` scope;
- `nonce`: in the authorization-code flow, as the service sent it.

No token carries a dID, a public key, or what admitted the account. A service learns which enrolled key signed in only as an opaque `sid`. Devices that share a key have the same `sid`.

**Flow 1: device token request, without a browser.** `POST /did-root-auth/v1/token`, signed by an enrolled device key. Body: `version`, `type: "TokenRequest"`, `audience`, `did`, `account_id`, `client_id`. did-login checks the signature profile (§6), that the dID is actively enrolled for that account, that the account is active, that the service is registered for this flow (`client_unknown`), and any due binding status check (§7.2). It then claims the nonce and responds in the format of a token-exchange response (RFC 8693 §2.2.1), although the request is not a token exchange:

```json
{
  "access_token": "eyJ…",
  "issued_token_type": "urn:ietf:params:oauth:token-type:id_token",
  "token_type": "N_A",
  "expires_in": 300
}
```

`access_token` is an ordinary ID token for that service (OpenID Connect Core §2), with `aud` its `client_id` and no `nonce`. Flow 1 is SIWK's optional direct-token profile (SIWK §2.6, D21): it serves only services that have chosen to accept ID tokens presented to them, and the device presents the token by the service's own interface. did-login never changes `aud` or other claims to fit a JWT-bearer authorization grant (RFC 7523) or a token exchange (RFC 8693); assertions for those wait on SIWK open issue 6 (§17.1). Tokens from this flow never revoke one another, so processes sharing a device need not coordinate them (§9.3).

**Flow 2: authorization code, for services that redirect to an identity provider.** did-login serves an authorization endpoint and a token endpoint for the authorization-code flow (OpenID Connect Core §3.1), with PKCE `S256` required (RFC 7636). Only `response_type=code` is supported. did-login shows no login page and keeps no browser session. A device completes each request by signing:

1. The service sends its client's user agent to did-login's authorization endpoint, as with any provider. did-login checks the request (a registered `client_id` for this flow, an exactly registered redirect URI, PKCE, and `openid` in `scope`) and, to a client that asks for JSON, returns its `issuer`, an authorization request ID (`request_id`), its expiry (`expires_in`, default 2 minutes), and the requesting `client_id`, which the client checks before signing (§9). An invalid request is answered as OpenID Connect Core §3.1.2.6 requires, redirecting only to a registered URI.
2. The client signs `POST /did-root-auth/v1/authorize` with its device key. Body: `version`, `type: "AuthorizeRequest"`, `audience`, `did`, `account_id`, `request_id`. did-login checks the signature, enrollment, and account as in flow 1, and that the request is pending (`authorization_request_invalid`), claims the nonce, completes the request, and returns `redirect_to`: the service's redirect URI with a one-time `code` (default lifetime 60 seconds), the service's `state`, and `iss` (RFC 9207).
3. The client follows `redirect_to`. The service redeems the code at did-login's token endpoint with its client authentication and PKCE verifier. did-login revalidates the account and enrollment and performs any due binding status check (§7.2) before issuing tokens. The service receives a signed ID token and a separate opaque bearer for UserInfo. Generate the bearer from 32 cryptographically random bytes, encode it as unpadded base64url, and store its SHA-256 digest with the claims and expiry. UserInfo accepts the bearer until the ID token’s expiry and returns the same claims. The service passes the bearer to UserInfo unchanged.

A client signs only an authorization request it reached itself by following the service's redirect, never a `request_id` from a link or another party (§9). `prompt=login` and `max_age` are met by the signature, and `auth_time` records it. `prompt=none` gets `login_required`, since did-login keeps no session. A code is redeemed once, by the service it was issued to, with the redirect URI and verifier it was issued with.

A person who opens the authorization endpoint in a browser, without a client that can sign, is shown how to sign in from their app. Handing a browser sign-in to a phone, as passkeys do with a QR code, is later (O15).

**No refresh tokens.** did-login issues none in any flow. Its token endpoint accepts only `authorization_code`; any other grant gets `unsupported_grant_type`. A device signs again whenever it needs a token (§4.1).

**Ending sign-in.** **Implements** SIWK §2.8 (D21). When an enrollment is removed (§7.5), or an account is locked or deactivated (§7.9), did-login stops issuing tokens for it at once, including at its token endpoint for codes issued before. It then sends each registered service with a back-channel logout URI a logout token (OpenID Connect Back-Channel Logout 1.0) naming that service's `sid`, or its `sub` for a whole account, and retries until the service accepts it or a configured time passes (default 24 hours). Tokens already issued stay valid until they expire, and bound only how long they can be presented. A session a service created from one lasts as its policy allows, and ends early only if the logout reaches the service and it acts on it. did-login promises no immediate end at services; an operator that needs a bound requires a logout URI at registration (§17.1) and verifies the service’s server-enforced expiry or reauthentication limit, including retained refresh tokens and cookies when logout delivery fails. Requiring a logout URI alone does not establish a bound. Shared Signals and CAEP `session-revoked` events are later (O14).

**Signing keys.** did-login generates its token-signing keys and never exports their private parts. A new key is published before it signs anything, and a retired key stays published until every token it signed has expired. Keys never appear in a log, error, or response.

**Later.** An identity-assertion token type (ID-JAG) for services that ask for one, once its draft settles (O14, SIWK open issue 6); Shared Signals events (O14); and a JWT-bearer request signed by the device itself (RFC 7523), for clients built on generic OAuth libraries.

## 8. Service configuration

**Implements** SIWK §2.10 (Requirements on Services), and adds the requirements of the integration fallback.

**Proposed (D17, D18).** How a service is configured is specified with that service; for Matrix, the Synapse and MAS settings, federation, and client trust settings are in did-chat. Any service must meet these requirements:

- A registered service (§7.12) verifies each ID token against did-login's published keys and checks its `iss`, `aud`, and expiry, as OpenID Connect requires. It links its own user to did-login's issuer and the token's `sub`, never to `preferred_username`, an email address, or any other claim, so a new device of the account, or later a root identity's replacement device (§18), reaches the same user. A different `sub` is a different user (D22).
- A registered service that keeps sessions of its own after accepting a token should register a back-channel logout URI and end the sessions of a `sid` or `sub` when did-login sends a logout. It should also limit how long its sessions last, or require sign-in through did-login again at intervals, since that, not the token lifetime, bounds access when a logout does not reach it (§7.12, D21).
- Supporting unattended sign-in is the service's choice. A service that supports it keeps out of its sign-in flow anything that needs a browser or a person, such as a script-only page, a challenge meant to tell people from software, or a consent, registration, or verification step (SIWK §2.10.1). Each service's fit is checked with it; for Matrix, in did-chat.
- With an integration, no other sign-up path of the service may create accounts, so none can claim a username did-login has reserved (§7.11). Logins an operator enables for recovery must not create new accounts.
- Enrollment decides who can sign in, never whom the service or its clients trust. Trust between devices and accounts stays the service's own, as Matrix cross-signing does.

Each did-login deployment binds signatures to itself through `audience` (§5, §6), so services that federate, as Matrix homeservers do, need nothing more from sign-in.

## 9. Client sign-in library

The direct client exposes a sign-in failure kind, optional HTTP status, parsed Retry-After and optional protocol error code. Read the status even when a proxy returns HTML, an empty body or an oversized body. Use only the bounded error code from a JSON object. Discard response bodies and error descriptions when reporting a failure.

| Kind | Client interpretation |
|---|---|
| `TemporarilyUnavailable` | Network failure, timeout, interrupted response, HTTP 429 or any HTTP 5xx, subject to the signed signup case below. This includes a 429 with either SIWK rate/limit code. A checked OAuth `server_error` or `temporarily_unavailable` also qualifies. |
| `RefusedForNow` | SIWK signup responses 403 `signup_closed`, 409 `operation_in_progress`, and 503 `upstream_unavailable`. A busy SIWK operation also reports 409 `operation_in_progress` outside signup. At discovery, authorization and every other signed operation, HTTP 503 is `TemporarilyUnavailable` even with `upstream_unavailable`. Only an initial signup routine may retry the three admission answers automatically. |
| `Refused` | The attempt cannot proceed with the supplied proof, account, enrollment, admission or operation. This includes the matching provider §7.8 signature, replay, identity, account, enrollment, admission, payment and conflict responses. A standard OAuth denial or interaction requirement also ends this attempt. |
| `Misconfigured` | Bad configuration, trust or certificate validation, callback mismatch, redirect limit, unexpected page or response. Also covers an invalid signing key, malformed public JWK, wrong signature length or encoding, and a locally unverifiable signature. Includes `invalid_request`, `audience_mismatch`, `client_unknown`, an HTML 404, and otherwise unrecognized status/code combinations. |
| `LocalStorage` | The client cannot open, lock or update its session store. |
| `SignerUnavailable` | The platform signer reports that its key is temporarily inaccessible, for example while the device is locked. |
| `SignerCancelled` | The user cancelled the platform request to use the key. |
| `SignerFailed` | The platform signer failed without a more specific cause. |
| `RandomUnavailable` | The operating system could not supply random bytes. |

The signer reports the same typed causes for reading its public key and for signing. The client sends a signed request only after key lookup, signing and local proof validation succeed. The caller chooses whether to start another attempt after a device failure or an outage. A valid Retry-After can be a delay in seconds or an HTTP date. A missing or malformed header supplies no delay. A locally detected failure has no HTTP status or SIWK code. These kinds are client API values.

**Broker support (deferred under D29).** Add an optional trusted route to the redirect client: the broker issuer, exact authorization endpoint and permitted transaction return endpoints/origins, its registered callback at did-login, and its client ID at did-login. Accept only the configured service, broker endpoints and final trusted provider in the expected sequence. Check exact issuer, expected upstream client and callback before signing. Keep cookies scoped to their origins and transaction, bind state at each client, and accept only the initiating native callback/response mode. Redirect hops do not inherit permission to submit consent forms. Only the pre-existing service-page contract can do that. The direct two-party route remains the default.

**Implements** the agent's side of SIWK §3, including the redirect rules of §3.6.1 (Following Redirects).

**Proposed (D16).** A Rust library, independent of any service, that any client uses to sign in. It owns:

- the device signer interface (§9.1) and did-login requests to the `base_url` the client found through discovery (§7.10), at the signed endpoints named in did-login's discovery document;
- getting tokens for registered services (§7.12): the device token request, and completing an authorization request without a browser by following the service's redirect itself. The library takes the authorization URL the service redirected to, never a bare `request_id`, and signs only when that URL is on the `base_url` the client trusts and the JSON response names that provider as `issuer` and, where the client knows it, the service it set out to sign in to as `client_id`;
- following redirects during one sign-in (SIWK §3.6.1, D21, D27): it keeps and returns cookies for that sign-in only, follows only `https` redirects up to a limit, and stops at the client's own registered callback (an `https` URL, a loopback URL with an IP literal, or a private-use URI scheme under RFC 8252). It records the service's response mode. In query mode it matches scheme, host, port and path exactly, preserves the registered query parameters, and reads only the added response parameters; in fragment mode everything before the fragment, including the registered query, must match exactly. It rejects unexpected modes, duplicate or ambiguous parameters, and wrong `state`. It reads the callback without requesting it. Any other non-`https` redirect ends the sign-in. The original redirect-only API reports a page as needing a browser. An opt-in caller can inspect a bounded service response after the provider step, including the first redirect of its own request. A single-use continuation submits to that same service page in the original cookie jar, checks the registered callback before navigation, and accepts only HTTPS redirects on the original service origin within the remaining hop limit;
- the account, device, and current token it keeps for each device (§9.2);
- token renewal across processes, with an integration (§9.3).

A client hands the resulting session to whatever calls the service. did-chat's shared client core hands it to matrix-rust-sdk, and its Swift and Kotlin bindings bring sign-in to apps (D16). The test clients here use the test integration (§16).

### 9.1 Signer interface

The library never holds an iOS device private key. It asks a platform signer for:

- the public JWK, from which the library derives the dID; and
- a signature over given bytes.

On iOS the signer uses a P-256 key in the Secure Enclave or in iCloud Keychain, as the app chooses, and returns `R || S` (or DER, which the library converts). Only the iCloud Keychain key can reach the person's next phone. A software signer, such as an agent's or a test's, is in-process and keeps an Ed25519 or P-256 key in its workspace. The signature base, digest, and headers are built by the library, never by the platform.

### 9.2 Persistent store

The library keeps the account, device, and current token in a store the client provides, per account and device. Several processes may use one store: an app and its notification extension, or an agent's long-running and short-lived commands. A client's own store for the service, such as a Matrix SDK store, lives beside it; did-chat specifies how its core coordinates the two.

**Proposed:** the library coordinates tokens itself (§9.3), using short transactions on its own tables.

### 9.3 Token renewal across processes

**Proposed.** With an integration, each login regenerates the device's token and revokes the previous one (§7.1, §7.3). Tokens for registered services never revoke one another (§7.12), so this section does not apply to them; how processes share a session the service issued is the service's concern (for Matrix, did-chat). With an integration, processes that share one device, such as the iOS app and its Notification Service Extension, or an agent's long-running and short-lived commands, must therefore:

- keep the current token in their shared store and read it from there;
- let only one process renew at a time, with the others using the token it stores;
- never let a late renewal response overwrite a newer token.

Otherwise each process's renewal revokes the others' tokens, and they keep renewing. A candidate design, a renewal lease in the shared store, is in did-chat's agent-client research (`docs/research/agent-client.md` §6 there).

## 10. Agent client

In did-chat (D16). What this spec requires of it, as of any client: it signs did-login requests through a signer (§9.1), keeps its device key in a directory the host preserves across restarts, and renews provider tokens under §7.12 or integration credentials under §9.3. A service’s own refresh behavior belongs to that service.

## 11. Agent wake-up

In did-chat (D16), with the wake gateway. Accepting the login extension needs no agent host integration (§16).

## 12. Connections between participants

Connections between participants are application conventions, for Matrix on ordinary rooms, specified in did-chat (D16). did-login and the service enforce none of them. This section keeps only what sign-in requires: that connections stay separate from signup.

### 12.1 Connection invitations

**Decided (D12).**

- A connection invitation asks two participants, such as an owner and an agent, to connect (did-chat spec §8.1). It is never permission to create an account.
- did-login never sees or checks a connection invitation. An invitation does not admit a signup, reserve a dID, enroll a dID in the inviter's account, or prevent anyone from signing up independently.
- An application may deliver an admission token (§7.2) in the same link as an invitation. They stay separate: the token admits one signup, and the invitation only asks to connect.
- A participant signs up on its own (§7.2) or reuses the account it already has. Repeated invitations create no additional accounts.

## 13. Privacy and retention

In did-chat (D16): what servers hold, message retention, and what remains after a purge.

## 14. Repository and deployment

### 14.1 Layout

**Proposed:** one Rust workspace.

```
crates/
  did-sig/           RFC 9421 profile and did:jwk (port of MPAS), used by server and clients
  did-login/         sign-in service, its OpenID Provider endpoints, and its integration interface (§7), as a library and a test binary
  did-login-client/  client sign-in library (§9)
  test-integration/  test integration, deliberately unlike any real service (§7.1)
  test-clients/      test clients on the sign-in library (§16)
conformance/         signature fixtures (§6), protocol test vectors, and integration conformance tests (§16)
deploy/              local environment for tests (§14.3) and the image build recipe integrations reuse
docs/features/       specifications and plans
specs/               Sign-In with Key, the normative protocol (D20)
```

The Matrix integration and the did-login image built with it, the client core and its Swift and Kotlin packages, the agent binary, and the wake gateway are in did-chat (D16, D17).

### 14.2 Upstream components

| Component | Licence | How used |
|---|---|---|
| MPAS signature code and fixtures | Apache-2.0 | Ported into `did-sig` with attribution |
| PostgreSQL | PostgreSQL licence | did-login's database, separate from the service's own |
| OMATrust attestations (EAS on OMAChain) | Not code; read only | Key Binding and Controller Witness attestations for `omatrust` signup (§7.2) |

did-root-auth uses no AGPL software. An integration that talks to AGPL software, as the Matrix integration does to Synapse and MAS, is governed by its own project, including its pins, mirrors, and any fork (for Matrix, did-chat).

**Proposed: how upstream is pinned.**
- **Container images** (PostgreSQL): pinned in `deploy/` by version and digest, so a moved tag cannot change what runs, and copied into the project's own registry.
- **Rust crates:** exact versions with `Cargo.lock` committed. crates.io does not delete published versions, so the lock file is enough for them.
- **Upgrades:** each one is a pull request that bumps one pin and passes CI, including the did-login tests.

O4 is resolved. did-root-auth and its workspace crates use [Apache-2.0](../../../LICENSE). Preserve third-party licences and applicable notices when distributing the code or binaries.

### 14.3 Local environment

`deploy/local` brings up did-login with the test integration and PostgreSQL, and an optional second did-login deployment for audience tests, with one command and synthetic accounts. No production service runs in it. A separate early OIDC proof profile starts did-login without an integration and a pinned Keycloak as a standard relying party and authorization server that accepts did-login's tokens by configuration (§16, plan P2B). It uses fixture accounts before persistence is built; P6A repeats the proof with the complete implementation. Keycloak is a test peer, not an integration. The local Matrix environment is in did-chat (D17).

### 14.4 Production hosting

did-login is deployed by an operator, for Matrix in the homeserver bundle specified in did-chat (D16, D17). With registered services only, it holds no credential for any service and may serve several services from one deployment (D18). What did-login requires of any deployment:

- With an integration, did-login holds the integration's credential (§7.1), so it runs beside the service, never as a separate hosted service. Its connections to the service's admin APIs and to its database stay on a private network.
- Its token-signing keys (§7.12) are its most sensitive secret: whoever holds them can sign in as any account to every service that trusts the deployment. They stay in did-login’s own storage, or later in an HSM, and never reach another container. Protect the separate subject-derivation secret as well; backups must preserve it together with stored subjects and account-ID reservations so a restore cannot rename accounts or permit identifier reuse.
- Its signed client endpoints (§7.2–§7.6, §7.12) and the OAuth endpoints services and their redirects reach (§7.10, §7.12) are public over HTTPS, at the `base_url` that discovery names (§7.10), so devices anywhere can sign up, get tokens, and renew. Its admin API (§7.9) is not reachable through those public routes.
- Back-channel logout signals (§7.12) go only to the logout URIs the operator registered.
- With `omatrust` signup enabled, it also reads an OMAChain RPC endpoint the operator configures; in the MVP it fetches nothing else from the internet (§7.2).

## 15. Dependencies and handoffs

| Where | Change | Needed for |
|---|---|---|
| `did-chat` | Connect Matrix as a registered service (§7.12) through MAS's upstream login (D18), keeping the Matrix integration on the integration interface (§7.1) as the fallback, which must pass the integration conformance tests (§16); build the did-login image. Build the shared client core on the sign-in library (§9). Its iOS handoff (`docs/handoffs/mpas-companions-ios.md` there) carries this spec's changes for the app: the superseded key binding (D6), separate accounts (D2, D3), adding a device (§7.4), token renewal in the app and its extension (§9.3), background signing (§7.3), and signing up with an admission token (D15, §7.2). | Matrix sign-in and messaging clients |
| The service the companion iOS app signs in to | Act as a trusted admission issuer (§7.2): issue admission tokens to signed-in people and for agents they invite, under its account controls. Where the operator of the did-login deployment runs it, lock the accounts of people it disables through the admin API (§7.9). | Signup |
| OMATrust (`omatrust-docs`) | Confirm that `authentication` is the key purpose for did-root-auth sign-in, that a Key Binding may name a `did:jwk` key, and how a Controller Witness identifies the controller that published a Key Binding (§7.2). | `omatrust` signup |
| `mpas-companions-ios` | Implement the iOS signer (§9.1), with the key storage that did-chat's MVP spec §14.1 asks for, and sign in through did-chat's Swift package. | iOS sign-in |

## 16. Acceptance criteria for the first vertical slice

The first gate proves sign-in on its own, against the test integration and, for the OAuth face (D18), standard OpenID Connect libraries and a pinned Keycloak as test peers. It needs no real service and no agent host integration, such as Muse. Matrix acceptance is in did-chat (D17).

1. `deploy/local` starts did-login with the test integration reproducibly from a clean checkout.
2. `did-sig` passes the RFC 9421 B.2.6 test, MPAS's Ed25519 and P-256 fixtures, and the did-root-auth fixtures for both suites.
3. A dID signs up with each MVP admission (§7.2), an admission token from a test issuer and an OMATrust Key Binding on an OMAChain test network, and logs in, proving possession of its key, with both Ed25519 and P-256 keys. The P-256 path uses a signer interface compatible with the iOS Secure Enclave signer.
4. With the test integration configured, the core works only through the integration interface (§7.1): every account and session change reaches the test integration, the core stores no session token, and the integration conformance tests pass against the test integration.
5. Adding a device needs both an authorization from an enrolled device and the new key's own signature; neither alone enrolls it.
6. With an integration, token renewal keeps the device ID.
7. Removing a device stops every flow from issuing it a token, and the removed dID can no longer sign in. With an integration, its session is revoked and the device removed through the integration; with registered services, each one with a logout URI receives a valid back-channel logout for its `sid`.
8. Rejection tests: invalid, expired, and replayed signatures; wrong audience; a body `did` that differs from the signing key; an unenrolled key; locked accounts; a signup the policy refuses, including each `admission_invalid` case of §7.8; an enrollment request not signed by the key being enrolled; an enrollment code that is expired, used, or redeemed by another account or dID.
9. Test clients using the sign-in library sign up, add a device, call an integration operation (§7.6), and renew tokens across processes that share one store (§9.3).
10. Every scenario in §16.1 passes.
11. With no integration configured, did-login works as an OpenID Provider (§7.12): its discovery document and key set validate; a device token request returns an ID token that an off-the-shelf OpenID Connect library verifies; an off-the-shelf relying-party library completes the authorization-code flow with PKCE while a test client signs, with no page shown and no cookie set; no response carries a refresh token; `sub` is the same for every device of an account and differs between accounts; no token carries a dID; and locking an account sends a valid back-channel logout for its `sub`.
12. A pinned Keycloak, configured only, accepts did-login's tokens as an upstream OpenID Connect provider (flow 2, without a browser), and reaches the same Keycloak user from two devices of one account. This shows that a standard service needs no SIWK-specific code (D18, D21). Its JWT Authorization Grant (flow 1) is no longer part of this criterion: an RFC 7523 assertion is addressed to the authorization server, and did-login no longer changes an ID token's `aud` to fit it (SIWK open issue 6, §17.1).

**Integration conformance tests.** **Proposed (D17).** Published in `conformance/` and run by every integration against its real service, they check that:

- each operation of §7.1 is safe to repeat;
- after a lost response, the lookups find the account and the session an earlier call created;
- regenerating a token revokes the previous one and keeps the device ID;
- revoking a session rejects its token and removes the device;
- a locked or deactivated account's tokens are rejected and cannot be regenerated. An integration whose service cannot do this declares it, which excludes `approval` mode with it (§7.2).

### 16.1 Replay, substitution, concurrency, and crash scenarios

**Proposed.** Each row is a test the slice must pass. Client-side scenarios moved to did-chat's agent-client research (`docs/research/agent-client.md` §11 there).

| Area | Scenario | Expected result |
|---|---|---|
| Signup | A captured signup request is sent again | `replay`; nothing is created twice |
| Signup | A request signed for one did-login deployment is sent to another | `audience_mismatch` |
| Signup | Two dIDs ask for the same username at once | One account is created; the other gets `username_taken` |
| Signup | The same dID sends two signup requests at once | One proceeds; the other gets `operation_in_progress`, and its retry returns the account |
| Signup | An enrolled dID signs up again, naming a different username | `key_already_enrolled`; nothing is created |
| Signup | A removed original key retries signup, including through an equivalent JWK encoding | `account_id_reserved`; the original account and its subjects remain unchanged, and no enrollment is restored |
| Signup | did-login crashes after the integration created the account, before recording it | The client's retry resumes the operation: one account |
| Signup | The response creating the session is lost | The retry finds the session by device and regenerates its token: one session, one device |
| Signup | A client never retries a partial signup | After the expiry, reconciliation revokes the session and locks the account |
| Signup | A second dID presents an admission token another dID already used | `admission_invalid`; one account |
| Signup | The response to a signup admitted by a single-use token is lost | The retry with the same token returns the account; the token is used once |
| Signup | An issuer or OMATrust subject reaches its signup limit | `admission_limit_reached`; nothing is created |
| Signup | OMAChain is unreachable during an `omatrust` signup | `upstream_unavailable`; nothing is created |
| Enrollment | A device authorizes `new_did`, which then signs up on its own before redeeming the code | The signup succeeds; the code fails with `key_already_enrolled` |
| Enrollment | An enrollment request for a new dID is signed by a different key | `identity_mismatch`; nothing is created |
| Enrollment | The new device crashes after the enrollment completed, before it saw the response | Its retry with the same code returns the same device and a working token |
| Enrollment | A device's enrollment is removed, and the device then retries its earlier enrollment request with the same code | `enrollment_code_invalid`; the enrollment stays removed |
| Login | A dID logs in naming an account it is not enrolled for | `key_not_enrolled` |
| Login | Two logins for the same dID arrive together | Both return tokens for the same device; only the later one works, and the device and its keys are unchanged |
| Login | A login's response is lost | The next login returns a working token for the same device |
| Sign-in | A URL-to-key binding that admitted a dID is revoked or expired | The next due check removes the enrollment before issuing anything, through `/login`, `/token`, `/authorize`, or code redemption; signed requests fail with `key_not_enrolled`, and code redemption with `invalid_grant`. Other OMATrust revocation semantics remain open (O16) |
| Removal | A removal is interrupted after the session was revoked | Sign-in with that dID fails at once; reconciliation removes the device |
| Tokens | A device token request names an unregistered service, or one not registered for that flow | `client_unknown`; no token |
| Tokens | An authorization request is completed twice, or after it expires | The second attempt gets `authorization_request_invalid`; one code is issued |
| Tokens | A code is redeemed twice, by another service, or with another redirect URI or PKCE verifier | `invalid_grant`; no further token |
| Tokens | A token request or authorization completion races the removal of its dID | Once the removal has started, no token is issued |
| Tokens | A service's back-channel logout endpoint is down when a device is removed | did-login retries until the service accepts it or the retry time passes |
| Tokens | A refresh-token or password grant reaches the token endpoint | `unsupported_grant_type` |
| Tokens | A code issued before a device's removal, or before its account was locked, is redeemed after it | `invalid_grant`; no token (D21) |
| Signatures | A request is replayed after its `expires` but within the clock skew | `replay`; the nonce was still retained (D21) |
| Subjects | An operator tries to change a registered service's subject type or a pairwise sector, including by moving its redirect URIs to another host | The update is refused; registration and existing subjects are unchanged. Same-host redirect updates are allowed. Services in the same sector receive the same account subject (D22, D24) |
| Subjects | Key B replaces signup key A on account A | `account_id` stays A; every existing `sub` stays unchanged and is 64 lowercase hexadecimal characters; removed key A cannot authenticate or recreate the account (D26) |

## 17. Open decisions

These numbers are did-root-auth's own (D25). did-chat's open decisions, including those moved there, are listed in did-chat and written here as "did-chat On"; did-chat's O16 and O17 are unrelated to O16 below.

| # | Decision | Recommendation |
|---|---|---|
| O1 | The signup policy production deployments use (D12). | D15 defines agent-carried evidence; D29 adds external evaluation without that evidence. OMATrust implementation remains deferred; Web Bot Auth and x402 are later work. `open` stays for development and testing only. |
| O2 | The reverse-DNS namespace for did-root-auth's Matrix discovery key. | Moved to did-chat (D17). |
| O3 | Default token lifetime. | With an integration, 15 minutes for the service's session, configurable. For tokens to registered services (§7.12), 5 minutes, at most 15, configurable per service. |
| O4 | Resolved in §14.2. | Apache-2.0 for the project and all workspace crates. |
| O5 | Keep MAS personal sessions or propose a native key-login grant to MAS upstream. | Moved to did-chat (D17). |
| O6 | Seven-day retention. | Moved to did-chat (D16). |
| O7 | Whether `approval` mode is offered with Matrix. | Moved to did-chat (D17). With any integration, the mode needs a lock that rejects existing tokens (§16). |
| O8 | The server name of the first production homeserver. | Moved to did-chat (D16). |
| O9 | Which standard verification method the iOS app and agents use between an owner and an agent (D13). | Moved to did-chat (D16). |
| O10 | Default durations: enrollment codes 10 minutes, admission tokens 10 minutes, Key Binding re-check every 24 hours, reconciliation after 15 minutes without progress, abandoned operations 24 hours. Client durations are in did-chat's agent-client research §12. | Keep as configurable defaults and adjust from the slice. |
| O11 | The default minimum OMATrust trust level, and the default signup limits per issuer and per subject. | "Intermediate" (a Controller Witness from an accepted witness); set the limits from the slice. |
| O12 | Which Key Binding proof types did-login verifies in the MVP. | Decide in the plan after checking Rust support for each; reject the others with `admission_invalid`. |
| O13 | The default subject type for registered services (§7.12). | `pairwise`, so services run by different organizations cannot link one person's accounts; `public` where one operator's services should share a user. Taken as the implementation choice for SIWK open issue 4 (§17.1). |
| O14 | When to add identity-assertion (ID-JAG) tokens and Shared Signals (CAEP) events (§7.12). | ID-JAG once its IETF draft is past working-group last call or a service the project needs requires it; CAEP when a registered service asks for it. Back-channel logout covers the MVP. Tracked as SIWK open issues 6 and 10 (§17.1). |
| O15 | How a person signs in to a service in a browser with a key held on a phone (§7.12). | Later. Follow the passkey pattern: the browser shows a QR code and the phone's app signs. No password fallback. Tracked as SIWK open issue 5 (§17.1). |
| O16 | OMATrust revocation beyond URL-to-key bindings, and cache/outage behavior for binding status re-checks. | Only URL-to-key binding revocation is settled. Apply its checks consistently across sign-in and token issuance flows (§7.2); resolve cache/outage behavior before implementing that branch. Do not infer broader controller, witness, or other attestation revocation policy; leave it open until separately decided. |

### 17.1 Implementation choices for SIWK's open issues

**Decided (D23).** SIWK's open issues (its Appendix B) stay open there. For each, this implementation takes the conservative choice: the one a later resolution can extend without breaking what is deployed. When an issue closes, revisit its row.

| SIWK issue | Implementation choice | Why it is safe to extend |
|---|---|---|
| 1. Align admission tokens with attestation-based client authentication | Implement `issuer` exactly as SIWK §3.4.2 specifies; no `cnf`. | An aligned format would be a new admission type; `issuer` stays valid. |
| 2. `keyid` as `did:jwk`, or a `Signature-Key` header | `keyid` as `did:jwk` (D4, D20). | Verifiers ignore other tags, so a later tag can run beside `siwk-v1`. |
| 3. Compare with the WIMSE signature profile | Nothing to build. | Tag-based selection is already in place (§6). |
| 4. Default subject type; sector of a service with no redirect URIs | `pairwise` by default; `public` only for a service registered for it. Authorization-code registrations use one common redirect host as their sector under OpenID Connect Core §8.1. No `sector_identifier_uri` support in the MVP; reject multiple or absent redirect hosts and any update that would change the sector. Direct-token-only registrations use `client_id` as their sector. Subjects are stored by account and sector, never recomputed (D22, D24). | Subject type and sector never change within a registration, so a later default applies only to new registrations. Explicit `sector_identifier_uri` support can be added later while preserving existing sectors. Pairwise subjects differ across sectors; registrations in one sector share the account's subject. |
| 5. People signing in in a browser with a key on a phone | Not built (O15). | Additive. |
| 6. Assertions for JWT-bearer grants and token exchange | Issue only ID tokens, `aud` always the `client_id` (D21). | A new token type, such as ID-JAG, would be added beside ID tokens (O14). |
| 7. Platform attestation as an admission type | Not built. | A new admission type. |
| 8. Finding the provider for a service that accepts direct tokens | The client's own configuration only (§7.10). | Discovery by the service can be added later. |
| 9. Venue | Not an implementation decision. | — |
| 10. Shared Signals events | Not built; back-channel logout only (O14). | Additive. |
| 11. Requiring services to support logout or a maximum session | did-login implements back-channel logout fully, and a deployment setting, off by default, that refuses registrations without a logout URI. | Whichever way the issue closes, did-login already supports it. |
| 12. Combining evidence and external checks | External evaluation only, no forwarded evidence or fallback (§7.2). | Can add explicit composition later. |
| 13. Broker discovery and authentication context | Pin deployment-configured broker endpoints and the expected registration (§9). | A future standard can supply the same trust inputs. |
| Not an issue: maximum clock skew | 30 seconds by default (§6). Nonces are kept through `expires` plus the skew. | A smaller skew is a setting. |

## 18. Future work: durable root identities across devices

**Future work (2026-11-21).** Extend the login service with a durable, self-certifying root identity that authorizes replaceable device identities.

**Revised 2026-11-24 (D21, D22, D24, D26).** SIWK §5 governs this direction, and where this section says otherwise, SIWK §5 wins:

- Each account is named permanently by its original signup DID (D26). A root has the authority that account granted it; adopting a root does not rename the account. It may authorize several device keys for one account, or intermediate identities with accounts of their own. Sharing a root never merges accounts by itself.
- A root's authority does not by itself include merging accounts, reaching every account it authorized, or reading encrypted messages. Routine operation works while the root is offline.
- Services see an ordinary issuer and subject. A root is disclosed to a service only if the controller chooses to and the service supports an opt-in extension.
- A controller relationship is authorized by both sides, root to intermediate and intermediate to root, with grants that need not be equal. An authorized account key must first sign a grant naming the root, the account, and its specific powers before the root can exercise them, including access through a different key. Proof of possession alone is not consent.
- A new subject is a new user. A root with an account-key-authorized recovery grant verified and recorded by the service beforehand is the only expected continuity mechanism. Disclosure alone grants no recovery authority; recovery names the specific old account and new issuer and subject and never merges accounts sharing a root.

This section does not change D6, the device enrollment and recovery rules in §7, the signature profile in §6, or the MVP acceptance criteria. No root-delegation endpoint or wire format is introduced by this section.

### 18.1 Identity model

The root public key, represented by a `did:jwk` or another explicitly supported self-certifying DID method, identifies an authority over the principal's accounts. Each account keeps its original signup DID as `account_id`, even after that key is removed; it is not renamed to the root or replacement device DID. Services see a root only if the controller discloses it (SIWK §5). A service may keep an internal database ID and its own account mapping, but that database ID is not the shared cryptographic identity. Services verify proof rooted in the authorized DID and independently decide which local permissions and accounts it may access. Under D18, did-login verifies that proof on its registered services' behalf: they see only the account's subject (§7.12) and need not understand roots or delegations.

The root private key can reside in a hardware token, a device secure element, or an HSM, including a cloud HSM. It is used infrequently to authorize or retire operational device keys, not for routine login or token renewal. Each device generates and retains its own private key. The relationship is:

```text
Root DID → root-signed delegation → device DID → RFC 9421 signed request
```

The device remains a distinct identity authorized to act for the root; it does not acquire the root private key. Replacing the device changes its delegation, not the root DID. Delegations identify the principal/account and permitted actions explicitly: a root controlling several agents must not implicitly merge those agents into one account or give every device access to all of them.

The delegation chain above is usable for an existing account only after an authorized key of that account has signed the corresponding grant to the root, and the verifier has validated it. A root cannot establish authority over an existing account by signing its own claim or by authorizing a new device key. The account's grant limits which operations the root can delegate; an intermediate with a separate account grants its own permissions separately.

### 18.2 Standards basis

Use the following as the basis for a separately specified interoperability profile, rechecking their status and pinning the selected versions when that profile is written:

- **W3C DID Core, capability delegation:** the published Recommendation describes a DID delegating a cryptographic capability to another party. It supplies the identity and verification relationships, not a complete delegation format, revocation system, or device-migration protocol. A selected DID method must support the needed verification relationships; the profile must not assume that an immutable `did:jwk` document can be edited to list delegates.
- **RFC 9421, HTTP Message Signatures:** the published RFC supplies request-signature mechanics and device proof of possession. It does not itself define root-to-device delegation. The future profile must specify how the delegation evidence is carried and bound to the signed request, alongside audience, freshness, and replay checks.
- **An Attenuated Delegation Profile for Automated Agents (`draft-hamr-oauth-agent-delegation-04`):** a candidate source for signed delegation chains and their use with RFC 9421. This is an individual Internet-Draft, not an adopted IETF standard or a committed dependency. Evaluate its applicability rather than adopting its headers or rules implicitly.

The initial target is one root-to-device delegation. Intermediate delegates and longer chains are later candidates; any such chain must prevent a delegate from granting more authority than it received. No new cryptographic algorithm is intended.

### 18.3 Device replacement and service behavior

The intended flow assumes that an authorized account key previously granted the root permission to replace devices for this account, and did-login verified and recorded that grant:

1. A new device generates a key pair and its device DID.
2. The root signs a delegation naming that device, its allowed service/audience and operations, and its validity period.
3. The device presents that delegation and an RFC 9421 request signed by its own key. did-login verifies both, including that the root's delegation is within the account's prior grant, before enrolling the device in the principal's account, in place of the authorization an enrolled device gives today (§7.4). Registered services then see the same `sub` with a new `sid` (§7.12), so they reach the same user and need no change. A service connected through an integration gets the new device through it, as with any enrollment.
4. Routine token renewal uses the device key while its delegation remains valid; the root need not be online.
5. The root retires the old device's delegation. did-login stops issuing it tokens at once, and services terminate associated sessions according to the profile's defined propagation and token-revocation rules; for registered services, the back-channel logout of the old device's `sid` (§7.12).

Root authorization does not bypass the operator's admission policy. Naming a device DID alone never enrolls it; the new device must prove possession. For Matrix, the account can remain the same while the replacement device has a new Matrix device ID and encryption store. Standard Matrix cross-signing, device verification, and key backup/recovery still govern encrypted-message trust and history. A root delegation is not a signature over the Matrix master key and does not automatically transfer encryption keys or message history.

### 18.4 Required design work before implementation

- Define the exact signed delegation format and encoding, supported DID methods and algorithms, issuer and delegate binding, audience, account/agent scope, permissions, validity, and delegation identifier. Specify request binding, replay protection, and verification order with conformance vectors.
- Define revocation authority, authenticated status distribution, cache limits, outage behavior, and enforcement latency. Stopping renewal alone does not invalidate an already-issued bearer token; specify expiry and upstream session revocation separately.
- Define migration from MVP enrollments explicitly, including the grant signed by an existing authorized account key, its scope, and its acceptance by the root. An existing device credential must not silently become a root or gain authority over additional accounts.
- Separate device replacement from root recovery. Changing a `did:jwk` root key changes its DID; succession or recovery requires an explicit, previously authorized mechanism and cannot be inferred from a database edit.
- Verify hardware signing support. A WebAuthn/FIDO credential signs a defined relying-party-bound assertion, not an arbitrary RFC 9421 or delegation document. Direct hardware signing or a separately defined WebAuthn approval proof must be selected and tested.
- Define how a root identity is presented across did-login deployments, for example as a token claim (§7.12), and how that fits pairwise subjects (O13). Presentation is opt-in per service. Before relying on it for continuity, the service must verify and record the account-key-signed recovery grant against the existing account; later it verifies a root-signed transition bound to that account, the service, and the new issuer and subject, with freshness checks and proof of possession by the new account key (SIWK §5.3, D22, D24). Within one deployment, services need nothing new: root delegation changes which devices did-login accepts, not what services receive (D18).
- Choose how the root holder approves a new device. OAuth compatibility is optional here; the device authorization grant (RFC 8628) and Client-Initiated Backchannel Authentication (CIBA) are candidate patterns.

## References

- Sign-In with Key (SIWK), the normative protocol: `specs/sign-in-with-key.md` (D20). Related efforts: `docs/research/related-efforts.md`.
- Messaging specification: `did-chat/docs/features/mvp/spec.md` (D16).
- Matrix integration: `did-chat/docs/features/mvp/spec.md` §13 (D17).
- iOS client specification: `mpas-companions-ios/docs/features/mvp/spec.md` (§9 messaging).
- MPAS HTTP profile: `mpas/specs/mpas-profile-http.md` §4.6; rationale in `mpas/docs/features/auth/decisions.md`.
- RFC 9421 HTTP Message Signatures; RFC 9530 Digest Fields.
- Future work (§18): [W3C DID Core capability delegation](https://www.w3.org/TR/did-core/#capability-delegation), [RFC 9421 HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html), and [An Attenuated Delegation Profile for Automated Agents, revision 04](https://www.ietf.org/archive/id/draft-hamr-oauth-agent-delegation-04.html) (individual draft; not an IETF standard).
- OMATrust specifications: `omatrust-docs/specification/omatrust-specification-reputation.md` (§6.2 Key Binding, §6.3 Controller Witness) and `omatrust-specification-proofs.md`; schemas in `rep-attestation-tools-evm-solidity/generated/`.
- Ethereum Attestation Service (EAS).
- RFC 7515 JSON Web Signature; RFC 7519 JSON Web Token.
- OAuth and OpenID Connect (D18, §4.1, §7.12): RFC 6749 OAuth 2.0; RFC 7636 PKCE; RFC 7523 JWT profile for authorization grants; RFC 8693 token exchange; RFC 8176 authentication method references and OpenID Connect EAP ACR Values 1.0 (which registers `pop`); RFC 9207 issuer identification; RFC 8252 native-app redirect URIs (the client's own callback, §9); RFC 7591 dynamic client registration (not in the MVP); RFC 8628 device authorization grant and OpenID Connect CIBA (for §18); OpenID Connect Core 1.0, Discovery 1.0, and Back-Channel Logout 1.0; OpenID CAEP 1.0 (final, August 2025) and the Shared Signals Framework; `draft-ietf-oauth-identity-assertion-authz-grant` (ID-JAG; working-group draft, revision 06 in October 2026); RFC 9635 GNAP (comparison only).
- Services that accept outside tokens, as documented on 2026-11-22: [Keycloak JWT Authorization Grant](https://www.keycloak.org/securing-apps/jwt-authorization-grant), [Keycloak identity-assertion grant](https://www.keycloak.org/26.7/securing-apps/identity-assertion-jwt-authorization-grant), [Ory Hydra JWT profile](https://www.ory.com/docs/hydra/guides/jwt), [Auth0 Custom Token Exchange](https://auth0.com/docs/authenticate/custom-token-exchange), [MCP Enterprise-Managed Authorization](https://blog.modelcontextprotocol.io/posts/enterprise-managed-auth/).
- IETF Web Bot Auth (later): `draft-ietf-webbotauth-httpsig-protocol`, which now includes the key directory; the separate directory drafts are replaced.
- x402 payment protocol.
- Matrix.org Foundation trademark policy.
