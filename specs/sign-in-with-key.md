---
title: "Sign-In with Key (SIWK)"
abbrev: "Sign-In with Key"
# Rename to draft-<author-surname>-sign-in-with-key before submission.
docname: draft-siwk-sign-in-with-key-latest
category: std
submissiontype: IETF
ipr: trust200902
v: 3
keyword:
 - OpenID Connect
 - HTTP Message Signatures
 - agents
 - key-based authentication
author:
 - fullname: "(to be filled)"
normative:
  RFC6265:
  RFC6749:
  RFC7515:
  RFC7517:
  RFC7518:
  RFC7519:
  RFC7636:
  RFC8032:
  RFC8037:
  RFC8252:
  RFC8414:
  RFC8693:
  RFC9110:
  RFC9207:
  RFC9421:
  RFC9530:
  OpenID.Core:
    title: OpenID Connect Core 1.0 incorporating errata set 2
    target: https://openid.net/specs/openid-connect-core-1_0.html
    date: 2023-12-15
    author:
      - org: OpenID Foundation
  OpenID.Discovery:
    title: OpenID Connect Discovery 1.0 incorporating errata set 2
    target: https://openid.net/specs/openid-connect-discovery-1_0.html
    date: 2023-12-15
    author:
      - org: OpenID Foundation
  OpenID.BackChannel:
    title: OpenID Connect Back-Channel Logout 1.0
    target: https://openid.net/specs/openid-connect-backchannel-1_0.html
    author:
      - org: OpenID Foundation
  OpenID.EAP:
    title: OpenID Connect Extended Authentication Profile (EAP) ACR Values 1.0
    target: https://openid.net/specs/openid-connect-eap-acr-values-1_0.html
    author:
      - org: OpenID Foundation
  IANA.AMR:
    title: Authentication Method Reference Values
    target: https://www.iana.org/assignments/authentication-method-reference-values/
    author:
      - org: IANA
  DID-JWK:
    title: "did:jwk"
    target: https://github.com/quartzjer/did-jwk/blob/main/spec.md
    author:
      - org: Decentralized Identity Foundation
informative:
  RFC7523:
  RFC7591:
  RFC8628:
  RFC8725:
  RFC9449:
  RFC9635:
  OpenID.CIBA:
    title: OpenID Connect Client-Initiated Backchannel Authentication Flow - Core 1.0
    target: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html
    date: 2021-09-01
    author:
      - org: OpenID Foundation
  OpenID.SIOPv2:
    title: Self-Issued OpenID Provider v2
    target: https://openid.net/specs/openid-connect-self-issued-v2-1_0.html
    author:
      - org: OpenID Foundation
  OpenID.IDA:
    title: OpenID Connect for Identity Assurance 1.0
    target: https://openid.net/specs/openid-connect-4-identity-assurance-1_0.html
    author:
      - org: OpenID Foundation
  WebAuthn:
    title: "Web Authentication: An API for accessing Public Key Credentials, Level 3"
    target: https://www.w3.org/TR/webauthn-3/
    date: 2026-08-25
    author:
      - org: W3C
  I-D.hardt-oauth-aauth-protocol:
  I-D.hardt-httpbis-signature-key:
  I-D.ietf-webbotauth-httpsig-protocol:
  I-D.ietf-wimse-http-signature:
  I-D.ietf-oauth-identity-assertion-authz-grant:
  I-D.ietf-oauth-identity-chaining:
  I-D.ietf-oauth-attestation-based-client-auth:

--- abstract

OpenID Connect leaves to each OpenID Provider how it authenticates its users. Passwords, one-time codes and passkeys fill that gap for people using a browser. Nothing standard fills it for software that holds its own key and has no browser and no person present, such as an AI agent.

Sign-In with Key (SIWK) defines how such software creates an account with an OpenID Provider, manages the keys enrolled in that account, and signs in, all with HTTP requests signed by its key. Services see ordinary OpenID Connect. SIWK requires no SIWK-specific authentication code in an OpenID Connect relying party: a service that already accepts an outside OpenID Provider accepts SIWK sign-in by configuration. Fully unattended sign-in additionally requires a service flow that can complete without interactive steps.

--- middle

# Introduction

## The Gap

An OpenID Connect relying party trusts an OpenID Provider to say who a user is. How the provider decides is outside OpenID Connect ({{OpenID.Core}}, Section 3.1.2.3). In practice it shows a page in the user's browser and asks for a password, a code, or a passkey {{WebAuthn}}.

Software agents increasingly need accounts of their own on the services they use. An agent can hold a private key, and can sign anything at any time, but it has no browser it wants to drive and no person to press a button. Today it gets a long-lived secret pasted into its configuration, or a refresh token obtained once by a person, or an account in a system built only for workloads inside one organization.

SIWK fills the gap for this case. The key holder proves possession of its key to the provider with signed HTTP requests {{RFC9421}}. The provider keeps the account, decides who may create one, and vouches for the account to services with standard ID tokens.

## Overview

SIWK has two interfaces, shown below.

~~~ ascii-art
+---------+ OpenID Connect +----------+ signed requests +-------+
| Service |<-------------->| Provider |<--------------->| Agent |
+---------+  (Section 2)   +----------+   (Section 3)   +-------+
     ^                                                      |
     |       the agent's own requests to the service        |
     +------------------------------------------------------+
~~~
{: title="Interfaces"}

Service to provider ({{service}}):
: A profile of OpenID Connect. The provider is an OpenID Provider and the service is a relying party. Nothing in this interface is new; the profile fixes which features a provider supports, and what a service that supports unattended sign-in must keep out of its own flow.

Agent to provider ({{agent}}):
: New. An agent signs up with its key, gets tokens for services, adds and removes keys, and completes an OpenID Connect authorization request without a browser, by signing.

Approvals, where someone other than the agent must agree before it gets an account or uses a service, are described in {{approvals}}. This version specifies only the provider's own admission of new accounts ({{admission}}).

A typical agent, signing in to a service that redirects to its identity provider:

1. Signs up with the provider once, with its key and whatever admission the provider requires ({{signup}}).
2. Starts sign-in at a service that supports unattended sign-in ({{unattended}}), which redirects it to the provider's authorization endpoint, as it would redirect a browser.
3. Asks the provider for JSON instead of a login page, signs the authorization request's identifier, and follows the redirect back to the service ({{authorize}}).
4. The service redeems the code with the provider, as with any OpenID Provider, and creates its own session for its user linked to the provider's issuer and subject.

An agent using a service that accepts ID tokens presented directly, under the optional profile of {{direct-token}}, instead asks the provider for an ID token with one signed request and presents it to the service ({{token-request}}).

## Design Goals

- **No SIWK-specific code in services.** A relying party that accepts an outside OpenID Provider accepts SIWK sign-in by configuration. Fully unattended sign-in additionally requires a service flow that can complete without interactive steps, which each service chooses to provide ({{unattended}}).
- **No browser and no person.** Every step between the agent and the provider is an HTTP request the agent signs.
- **The account outlives its keys.** Services identify the account, never a key, so keys can be added, removed and replaced without the service noticing.
- **No provider refresh tokens.** The key is the long-lived credential at this provider. An agent signs again whenever it needs a provider token. A service's own session and refresh credentials are governed by that service ({{logout}}).
- **No central provider.** Anyone can operate a provider. A service trusts the providers it configures, and the issuer and subject together name an account.
- **Policy stays with the provider.** How services register, who may create an account, and how lost accounts are recovered are each provider's choice. This document says what each must establish, and defines formats only where agents need them, without making any one way mandatory.

## Out of Scope

- Anything a service does after sign-in, including approving actions, deciding which devices its own users trust, and how long its sessions last.
- How an agent stores and protects its key.
- How a service tells its agents which provider to use, other than by redirecting to it.
- Sign-in by a person in a browser with a key held on another device. See {{open-issues}}.

## Conventions and Definitions

{::boilerplate bcp14-tagged}

Service:
: A relying party ({{OpenID.Core}}) that accepts sign-in from a provider. In OAuth terms, a client of the provider.

Provider:
: An OpenID Provider that implements this document.

Operator:
: Whoever runs a provider and sets its policy.

Agent:
: Software that holds a device key and signs requests with it: an autonomous agent, or an app acting for a person on that person's devices. In the authorization code flow the agent also acts as the user agent ({{RFC6749}}).

Device key:
: A signing key pair that an agent signs its requests with. Usually each device has its own. One participant's devices can also share one through storage that only that participant controls ({{keys}}). Its private part is never sent to a provider, a service or another participant.

Key identifier:
: The `did:jwk` {{DID-JWK}} of a device key.

Account:
: A provider's record of one participant, identified permanently by the original signup key's canonical DID ({{keys}}). Its currently enrolled device keys may change without changing that identifier.

Enrollment:
: The association of one device key with one account.

Controller:
: The person or organization responsible for an agent. Used only in {{approvals}} and {{root}}.

# Service to Provider: OpenID Connect Profile {#service}

A provider is an OpenID Provider as defined in {{OpenID.Core}}, with the requirements of this section. A service interacts with it only as OpenID Connect describes.

## Provider Metadata {#metadata}

A provider MUST publish OpenID Connect Discovery metadata {{OpenID.Discovery}} at `/.well-known/openid-configuration` under its issuer identifier. Its issuer identifier MUST be an `https` URL with no query or fragment.

The metadata MUST contain, in addition to what {{OpenID.Discovery}} requires:

| Parameter | Value |
|---|---|
| `response_types_supported` | `code` only |
| `grant_types_supported` | `authorization_code` only |
| `code_challenge_methods_supported` | includes `S256` |
| `subject_types_supported` | includes `pairwise` |
| `id_token_signing_alg_values_supported` | includes `RS256` |
| `backchannel_logout_supported` | `true` |
| `backchannel_logout_session_supported` | `true` |
| `authorization_response_iss_parameter_supported` | `true` |
{: title="Required OpenID Connect metadata values"}

It MUST also contain the SIWK parameters, which tell agents where to send signed requests:

| Parameter | Requirement | Value |
|---|---|---|
| `siwk_versions_supported` | REQUIRED | JSON array of supported request versions. This document defines `"1"`. |
| `siwk_register_endpoint` | REQUIRED | URL for signup ({{signup}}). |
| `siwk_token_endpoint` | OPTIONAL | URL for direct token requests ({{token-request}}). Present if the provider supports them. |
| `siwk_authorize_endpoint` | REQUIRED | URL for completing authorization requests ({{authorize}}). |
| `siwk_key_authorization_endpoint` | REQUIRED | URL for authorizing a new device key ({{add-device}}). |
| `siwk_key_enrollment_endpoint` | REQUIRED | URL for enrolling a new device key ({{add-device}}). |
| `siwk_key_removal_endpoint` | REQUIRED | URL for removing a device key ({{remove-device}}). |
| `siwk_admission_types_supported` | REQUIRED | JSON array of types accepted in the request's `admission` member ({{admission}}). An empty array means the provider accepts no such types. It makes no claim about eligibility or provider-side checks. |
{: title="SIWK metadata parameters"}

## Service Registration {#registration}

How a service registers with a provider is the provider's policy. A provider MAY use manual configuration, Dynamic Client Registration {{RFC7591}}, or any other means. Whatever the means, a registration establishes:

- the service's `client_id`;
- how the service authenticates at the token endpoint. `private_key_jwt` is RECOMMENDED;
- whether the service uses the authorization code flow ({{code-flow}}), the optional direct token profile ({{direct-token}}), or both;
- for the authorization code flow, the service's exact redirect URIs;
- the subject type, `pairwise` or `public`, and for `pairwise` the sector identifier ({{subjects}});
- a back-channel logout URI ({{logout}}), optional unless the operator requires one.

A provider MUST NOT issue tokens for a service that is not registered for the flow requested.

## ID Tokens {#id-tokens}

Every ID token a provider issues is a JWT {{RFC7519}} signed with one of its published keys, with the `kid` header parameter naming the key. It contains:

`iss`, `iat`, `exp`, `jti`:
: As in {{OpenID.Core}}. Lifetimes SHOULD NOT exceed 15 minutes.

`aud`:
: The service's `client_id`, as {{OpenID.Core}} requires. A provider MUST NOT replace it with another value, such as a token endpoint URL, to suit another protocol ({{direct-token}}).

`sub`:
: The account's subject identifier for this service ({{subjects}}).

`auth_time`:
: When the agent's signature was created.

`amr`:
: `["pop"]`, proof of possession of a key ({{IANA.AMR}}, registered by {{OpenID.EAP}}).

`sid`:
: Identifies the enrollment that signed in, as seen by this service ({{subjects}}).

`nonce`:
: In the authorization code flow, the value the service sent.

`preferred_username`:
: OPTIONAL. The account's suggested name ({{signup}}), if it has one and the service requested the `profile` scope.

Under this profile, an ID token MUST NOT contain a key identifier, a public key, or what admitted the account. A separately specified extension could relax this for a service that requests a disclosure the controller has allowed ({{root}}); this document defines none.

## Subject Identifiers {#subjects}

`sub` MUST be derived from the account's permanent `account_id`, the original signup DID, rather than from whichever key is signing the current request or from a suggested name. Every enrollment of an account yields the same `sub` for a given service, including after the original key is removed. The account DID MUST NOT appear directly as `sub` under this profile ({{id-tokens}}). A provider uses a private derivation or stored mapping so services cannot recover the DID or correlate pairwise subjects merely by knowing a candidate DID. A public subject is a stable opaque value shared across the provider's public-subject services; it is not the raw account DID.

A provider MUST support `pairwise` subject identifiers as defined in {{OpenID.Core}}, Section 8.1, and MAY support `public` ones. For a `pairwise` service, the provider MUST also derive `sid` per service, so that `sid` cannot link the account across services either. For a `public` service, `sid` MAY be the same for every service.

A different `sub` is a different user to the service ({{service-reqs}}), and this document defines no way to tell a service that a new subject belongs to an existing user ({{continuity}}). A provider therefore MUST NOT change a registered service's subject type, or the sector identifier its pairwise subjects are computed from, while the registration exists. For a service using the authorization-code flow, the sector MUST be determined as specified in {{OpenID.Core}}, Section 8.1; the sector for a direct-token-only service remains open issue 4. A provider MUST reject registration changes, including redirect URI updates, that would change that sector. Pairwise subjects are stable for an account and sector: services registered in the same sector receive the same `sub` for that account.

## Authorization Code Flow {#code-flow}

A provider supports the authorization code flow of {{OpenID.Core}}, Section 3.1, with these restrictions:

- `response_type` MUST be `code`.
- PKCE {{RFC7636}} with `S256` is REQUIRED.
- The provider MUST include `iss` in authorization responses {{RFC9207}}.
- The provider keeps no browser session. A request with `prompt=none` gets the error `login_required`. `prompt=login` and `max_age` are satisfied by the agent's fresh signature, which `auth_time` records.
- The provider shows no login page to an agent. It completes each request when an agent signs it ({{authorize}}).
- Authorization codes are single-use and SHOULD expire within 60 seconds.
- The token endpoint returns an ID token and an access token usable only at the provider's UserInfo endpoint, which returns the same claims as the ID token.

A person who opens the authorization endpoint in a browser, with no agent that can sign, SHOULD be shown how to sign in with their app.

## Direct Token Use (Optional Profile) {#direct-token}

This section is a separate, optional profile. A provider that supports the authorization code flow need not support it, and a service that accepts sign-in through the authorization code flow does not thereby accept ID tokens presented directly. A provider that supports it publishes `siwk_token_endpoint`, and issues tokens under it only for services registered for it ({{registration}}).

In this profile an agent gets an ID token from the provider with one signed request ({{token-request}}) and presents it to a service that has chosen to accept ID tokens presented to it. The token is an ordinary ID token ({{id-tokens}}): its `aud` is the service's `client_id`, and it contains no `nonce`. The service validates it as {{OpenID.Core}}, Section 3.1.3.7 describes, except for the `nonce` check. How the agent presents it is the service's own interface.

Some services accept an outside identity token in another role: as the assertion of a JWT bearer authorization grant {{RFC7523}}, or as the subject token of a token exchange {{RFC8693}}. Those roles have audience and typing rules of their own; a JWT bearer grant, for example, requires the audience to identify the authorization server. A provider MUST NOT change an ID token's `aud` or other claims to satisfy them. Whether a service's authorization server accepts a SIWK ID token in such a role is that server's policy, outside this profile. Assertions made for those roles are left open ({{open-issues}}).

## No Refresh Tokens {#no-refresh}

A provider MUST NOT issue refresh tokens. Its token endpoint MUST reject every grant type except `authorization_code` with `unsupported_grant_type`. An agent signs again whenever it needs a new provider token. This restriction does not prohibit a service from issuing its own refresh credentials; those follow the service’s policy ({{logout}}).

A service that turns a provider's ID token into a longer session of its own decides that session's lifetime and renewal.

## Ending Sign-In {#logout}

When an enrollment is removed or an account is locked or deactivated, four separate mechanisms are involved, and they end access at different times.

New issuance:
: When an enrollment is removed ({{remove-device}}), the provider MUST stop issuing tokens for it immediately, including at its token endpoint for authorization codes issued before the removal. When an account is locked or deactivated, the provider MUST likewise stop issuing tokens for the account immediately.

Token expiry:
: ID tokens already issued remain valid until they expire, and the provider cannot recall them. Their lifetime bounds how long they can be presented, not how long anything a service created from them lasts.

Back-channel logout:
: The provider MUST send each affected service that registered a back-channel logout URI a logout token {{OpenID.BackChannel}}, naming that service's `sid` for a removed enrollment, or its `sub` for an account. It SHOULD retry delivery until the service accepts it or a time the operator configures has passed. Logout reaches only services that registered for it, and takes effect only if delivery succeeds and the service acts on it. The provider cannot confirm that the service did.

The service's own session:
: A session that a service created from an ID token lasts as long as the service's policy allows, which can be far longer than the ID token: a token valid for five minutes can start a session that lasts days. Where logout does not reach the service, or the service does not act on it, the session ends only when it expires or the service requires sign-in through the provider again ({{service-reqs}}).

This document therefore does not promise that removing a key or deactivating an account ends access at services immediately. An operator that needs a bound MAY make support for back-channel logout, or a maximum session lifetime, a condition of registration ({{registration}}).

## Token-Signing Keys

A provider MUST publish its token-signing public keys at its `jwks_uri`. A new key MUST be published before it signs anything, and a retired key MUST stay published until every token it signed has expired. Private parts of token-signing keys MUST NOT leave the provider.

## Requirements on Services {#service-reqs}

Accepting sign-in from a provider needs no SIWK-specific authentication code: a service validates and uses the provider's ID tokens as it would any OpenID Provider's. A service that accepts sign-in from a provider:

- MUST validate ID tokens as {{OpenID.Core}} requires, including `iss`, `aud` and `exp`;
- MUST identify its user by the pair of `iss` and `sub`, and never by `preferred_username`, `sid`, or any other claim. A new key of the same account then reaches the same user;
- SHOULD register a back-channel logout URI, and end its own sessions for a `sid` or `sub` when it receives a logout token;
- SHOULD limit how long its own sessions last, or require sign-in through the provider again at intervals suited to its risk. Where a logout token does not reach it, this policy, not the ID token's lifetime, bounds access after a key is removed ({{logout}}).

### Unattended Sign-In {#unattended}

Whether an agent can sign in unattended also depends on the service's own flow around sign-in, which is outside the provider's control. A service may require registration, consent, email verification, or other interactive steps that an agent cannot complete. Such a service still accepts SIWK sign-in by configuration, but agents cannot use it unattended.

A service supports unattended sign-in by choice, and configures or adapts its flow to do so. A service that supports it through the authorization code flow MUST NOT place anything between the start of sign-in and the redirect to the provider, or between the redirect back and the end of sign-in, that needs a browser or a person: a page that requires a script to proceed, a challenge meant to tell people from software, or a consent, registration or verification step that the agent cannot complete by itself.

# Agent to Provider: Signed Requests {#agent}

## Keys and Identifiers {#keys}

A device key MUST be an Ed25519 key {{RFC8032}} or an ECDSA P-256 key. A provider MUST accept both.

The key identifier is the key's `did:jwk` {{DID-JWK}}: the public JWK {{RFC7517}}, with no private members, encoded as the method-specific identifier. Its verification key is decoded from the identifier itself. Nothing is fetched to resolve it.

On one provider, a key is enrolled in at most one account. An account may have many enrolled keys. The same key MAY hold separate accounts on different providers; a request signed for one provider cannot be used at another because it names its audience ({{signing}}).

One participant's devices can share a device key, for example through a platform's synced keychain, so that a new device can sign in without an enrolled device being present. The provider sees one key and one enrollment, and cannot tell those devices apart. A key is never shared between participants.

At initial signup, `account_id` MUST be the signup key's canonical `did:jwk`. For this identifier, serialize only `crv`, `kty`, and `x` for Ed25519, or `crv`, `kty`, `x`, and `y` for P-256, in that order, as a UTF-8 JSON object without whitespace; the coordinates use their canonical unpadded base64url encoding. Encode those JSON bytes as unpadded base64url after `did:jwk:`. Optional JWK members and member ordering do not create new account identities. Providers MUST enforce enrollment and account-identifier uniqueness by the underlying public key as well as its canonical identifier. This does not change the requirement that the signed body's `did` equals its signature's `keyid` ({{signing}}).

The account ID MUST remain unchanged when keys are added, removed, or replaced. It names the account; it does not grant access. A request's `did` identifies its current signing key, which MUST be authorized for the named `account_id`, and need not equal that ID. An authorized replacement key therefore continues using the original account DID and the same service subjects. Root-authorized replacement remains future work ({{root}}).

A provider MUST NOT assign an account ID to a different account, even after removal of its original key or retirement of the account. It retains the identifier reservation. Signup by a removed original key MUST NOT restore its enrollment or recreate the account; without an active enrollment or a resumable signup, it fails with `account_id_reserved`. Re-enrollment requires the ordinary authorization or recovery procedure. Equal account DIDs on two providers do not establish cross-provider authority or service-account continuity ({{continuity}}).

## Request Signing {#signing}

Every request to a SIWK endpoint is an HTTP `POST` with a JSON body, signed by a device key under HTTP Message Signatures {{RFC9421}} as follows.

### Signature Parameters

- The covered components MUST be exactly `("@method" "@path" "content-digest")`. `@authority` and `@target-uri` are not covered, because proxies that terminate TLS may rewrite `Host`; the body's `audience` binds the request to the provider instead.
- `Content-Digest` {{RFC9530}} with `sha-256` is REQUIRED and MUST match the body.
- `keyid` MUST be the signer's key identifier.
- `alg` MUST be `ed25519` or `ecdsa-p256-sha256`, matching the key. ECDSA signatures are the 64-byte concatenation of R and S.
- `created`, `expires` and `nonce` are REQUIRED. `expires` minus `created` MUST NOT exceed 60 seconds.
- `tag` MUST be `siwk-v1`. The label is not significant.

A verifier selects the one `Signature-Input` member whose `tag` is `siwk-v1`, ignoring members with other tags. A request with zero or several such members MUST be rejected.

### Request Body

The body is a JSON object, sent with the media type `application/json`. Every request body contains:

| Member | Value |
|---|---|
| `version` | `"1"` for this document |
| `type` | The request type, named in each section |
| `audience` | The provider's issuer identifier, exactly |
| `did` | The signer's key identifier. MUST equal `keyid`. |
| `account_id` | The account the signer acts for. Absent only at signup. |
{: title="Common request members"}

### Verification

A provider verifies a signed request in this order, and rejects it with the first error that applies ({{errors}}):

1. Exactly one `siwk-v1` signature, with the required parameters (`signature_missing`).
2. `alg` matches the key decoded from `keyid` (`algorithm_mismatch`).
3. The signature is valid (`signature_invalid`).
4. The current time is within `created` and `expires`, allowing the provider's configured clock skew (`signature_expired`).
5. `Content-Digest` matches the body (`digest_mismatch`).
6. The body is well formed, its `version` is supported, and its `type` is the one the endpoint takes (`invalid_request`).
7. `audience` is the provider's issuer identifier (`audience_mismatch`).
8. `did` equals `keyid` (`identity_mismatch`).
9. Except at signup and enrollment, the key is actively enrolled in `account_id` (`key_not_enrolled`), and the account is active (`account_locked`, `account_pending`, `account_deactivated`).
10. The request-specific checks of its section.

Only then does the provider claim the nonce, atomically and immediately before changing any state. A nonce already claimed is rejected with `replay`. A claimed nonce MUST be retained at least until the latest time at which the provider could still accept the signature: `expires` plus the largest clock skew the provider allows. A request that fails verification does not consume its nonce.

### Proof of Possession

A key is enrolled in an account only by a request signed with that key: signup ({{signup}}) and enrollment ({{add-device}}). Naming a key in a request signed by another key enrolls nothing, reserves nothing, and grants nothing.

## Finding the Provider {#finding}

An agent MUST obtain a provider's issuer identifier from a source it already trusts: its own configuration, or a service it has chosen to sign in to, through that service's redirect ({{redirects}}) or the service's own discovery mechanism. An agent MUST NOT let a link, an invitation, or another party's discovery replace a provider it already trusts for a service.

The agent then reads the provider's metadata ({{metadata}}) to find its SIWK endpoints.

## Signup {#signup}

An agent creates an account by sending a request of type `RegisterRequest` to `siwk_register_endpoint`, signed by its new device key. In addition to the common members, minus `account_id`:

`username`:
: OPTIONAL. A name the account suggests for itself. It is not unique and identifies nothing; a provider MAY release it as `preferred_username`.

`device_display_name`:
: OPTIONAL. A label for this key.

`admission`:
: OPTIONAL. Evidence or an admission procedure selected by the agent ({{admission}}). A provider may evaluate a signed request that omits this member.

~~~ json
{
  "version": "1",
  "type": "RegisterRequest",
  "audience": "https://login.example.org",
  "did": "did:jwk:eyJjcnYiOiJFZDI1NTE5Iiwia3R5IjoiT0tQIi...",
  "username": "research-agent",
  "admission": { "type": "issuer", "token": "eyJ..." }
}
~~~

The provider:

1. Verifies the request ({{signing}}), except that the key need not be enrolled.
2. If the key is already enrolled on this provider, returns that account's result without creating anything, provided `username` is absent or matches the account's; otherwise it rejects the request with `key_already_enrolled`. This makes signup safe to retry with a new signature.
3. Resumes any earlier signup under {{retries}}. Otherwise, if this key's canonical DID is reserved as an account ID from an earlier signup, rejects with `account_id_reserved`; a signature by the original key does not restore removed authority.
4. Otherwise evaluates the admission under its policy, and on refusal creates nothing.
5. Creates the account with `account_id` equal to the signup key's canonical DID, creates its enrollment, and records what admitted the account. Identifier reservation and creation are atomic.

The response is a JSON object:

`account_id`:
: The account's permanent DID. At initial signup this is the signup key's canonical DID; a retry by another key already enrolled in an account returns that account's existing ID, not the retrying key's DID.

`account_status`:
: `active`, or `pending` if the account needs the operator's approval before it can sign in ({{operator-approval}}).

`approval_code`:
: Present when `account_status` is `pending`. A short code the agent shows to whoever approves it.

### Admission {#admission}

Who may create an account is the provider's policy. A provider MAY accept several admission types, and lists them in `siwk_admission_types_supported`. The request's `admission` member is a JSON object whose `type` member names the type; its other members are defined by the type.

This document defines two types: `issuer` ({{admission-token}}) and `approval` ({{operator-approval}}). Other specifications MAY define more ({{iana}}), for example a key attestation published by an organization, a payment, or a key listed in a domain's key directory.

An admission type decides only whether an account may be created. It never reserves a key or an account for anyone. A provider MUST record on the account what admitted it, so that the operator can find every account a given source admitted.

A provider MAY evaluate eligibility using information it obtains independently of the agent. Omitting `admission` requests signup under the provider's policy and conveys no evidence of eligibility. Accepting every new key without an eligibility check is suitable only for testing. A provider MUST NOT create an account on a failed required check. A completed decision to deny signup returns `signup_closed`; temporary failure of a required external check returns `upstream_unavailable`. Invalid supplied evidence retains its defined error. The selection, composition and implementation of provider-side checks and the conveyance of evidence to a decision service are outside this protocol.

### Admission Tokens {#admission-token}

With admission type `issuer`, a party the operator trusts, such as the backend of an app that people sign in to, vouches for the signup after applying its own account controls. The `admission` object has a `token` member containing an admission token: a JWS {{RFC7515}} in compact serialization, with:

- header `typ` equal to `siwk-admission+jwt` {{RFC8725}};
- header `alg` equal to `EdDSA` {{RFC8037}} or `ES256` {{RFC7518}}, signed by one of the keys the operator configured for that issuer;
- claims `iss`, the issuer's configured identifier; `aud`, the provider's issuer identifier; `jti`, unique per issuer; and `iat` and `exp`, at most the operator's configured lifetime apart;
- optionally `sub`, which MUST then equal the request's `did`;
- optionally `ref`, an opaque reference to the issuer's own user, recorded with the account.

A token admits one signup. The provider MUST consume it when it creates the account, so that only a retry by the same key ({{retries}}) can use it again. A token without `sub` is a bearer secret until it expires. An issuer that knows the key at issue time SHOULD set `sub`.

### Operator Approval {#operator-approval}

With admission type `approval`, the provider creates the account with `account_status` `pending` and returns an `approval_code`. A pending account cannot get tokens (`account_pending`). The operator activates it after matching the code by means of its own choosing. The `admission` object has no other members.

## Getting a Token for a Service {#token-request}

Under the optional direct token profile ({{direct-token}}), an agent gets an ID token by sending a request of type `TokenRequest` to `siwk_token_endpoint`, with the additional member `client_id`, the service's client identifier.

The provider verifies the request ({{signing}}), checks that the service is registered for direct tokens (`client_unknown`), and issues an ID token whose `aud` is `client_id`. It responds in the format of a token exchange response ({{Section 2.2.1 of RFC8693}}), although the request is not a token exchange:

~~~ json
{
  "access_token": "eyJ...",
  "issued_token_type": "urn:ietf:params:oauth:token-type:id_token",
  "token_type": "N_A",
  "expires_in": 300
}
~~~

`access_token` is the ID token. Tokens issued this way never revoke one another, so processes that share a key need not coordinate.

## Completing an Authorization Request {#authorize}

When a service redirects an agent to the provider's authorization endpoint ({{code-flow}}), the agent requests that URL with an `Accept` header field that lists `application/json` and not `text/html`. The provider validates the authorization request as {{OpenID.Core}} requires. If it is valid, the provider responds `200` with a JSON object:

`issuer`:
: The provider's issuer identifier.

`request_id`:
: An identifier for this pending authorization request, with at least 128 bits of entropy.

`expires_in`:
: Seconds until the request expires. SHOULD NOT exceed 120.

`client_id`:
: The service that made the request.

An invalid authorization request is answered as {{OpenID.Core}}, Section 3.1.2.6 requires, redirecting only to a registered redirect URI.

The agent then sends a request of type `AuthorizeRequest` to `siwk_authorize_endpoint`, with the additional member `request_id`. The provider verifies the request ({{signing}}), checks that `request_id` names a pending request that has not expired (`authorization_request_invalid`), completes it for the account, and responds with a JSON object containing `redirect_to`: the service's redirect URI with the authorization response parameters `code`, `state` and `iss`. A pending request MUST be completed at most once.

The agent follows `redirect_to`. The service redeems the code at the provider's token endpoint as with any OpenID Provider.

### Following Redirects {#redirects}

An agent signing in through the authorization code flow acts as the user agent. It:

1. starts sign-in at a service it chose, by the service's own means. If those means make the agent an OAuth client of the service, as a native app is {{RFC8252}}, the agent records the redirect URI it registered and sent for this sign-in: its callback ({{callback}});
2. follows HTTP redirects ({{RFC9110}}, Section 15.4), up to a limit it sets. It first checks each redirect target against its callback; any other target it follows only if it is an `https` URL, and it stops at any other;
3. stores and returns cookies as a user agent does {{RFC6265}}, for the duration of that one sign-in, and discards them afterwards unless the service's session lives in them;
4. on reaching a URL whose origin and path equal the `authorization_endpoint` of a provider it trusts for this service ({{finding}}), requests it as described above, and checks that the response's `issuer` is that provider and, where the agent knows it, that `client_id` matches the registration expected for this sign-in (the intermediary's registration in a brokered flow);
5. signs the `request_id`, follows `redirect_to` under the same rules, and continues until it reaches its callback or a response that is not a redirect.

A service can trust an intermediary that is itself a registered OIDC client of the SIWK provider. In that case the expected client at the SIWK authorization endpoint is the intermediary's registration. Before signing, the agent MUST establish that this intermediary, registration and provider belong to the sign-in it initiated, using configuration or discovery obtained from a source it already trusts for the service ({{finding}}). A redirect alone MUST NOT expand that trust. An implementation without an established route MUST stop. The service's means of signaling the requested authentication method and publishing this association are deployment choices.

What the agent receives from the service at the end is the service's own.

An agent MUST sign only a `request_id` that it received from a trusted provider's authorization endpoint in a sign-in it started itself. It MUST NOT sign a `request_id` or follow an authorization URL received in any other way, such as in a message or a link. If the service responds with anything that needs a browser or a person, before the redirect to the provider or after the redirect back, the agent cannot sign in through this flow ({{unattended}}).

#### The Agent's Callback {#callback}

An agent's callback is a redirect URI that the agent itself registered with the service, in one of the forms {{RFC8252}} defines for native apps: an `https` URL; a loopback URL with an IP literal, `http://127.0.0.1:port/path` or `http://[::1]:port/path` ({{Section 7.3 of RFC8252}}); or a private-use URI scheme ({{Section 7.1 of RFC8252}}). It is not the service's redirect URI at the provider, which the agent follows as any other `https` redirect.

A redirect target is the callback only if it matches the callback the agent sent for this sign-in under the response mode established for the service's flow. The scheme, host, port and path MUST match exactly. For `query` mode, any registered query parameters MUST be preserved without alteration and the response parameters are read from the added query parameters; an unexpected fragment is rejected. For `fragment` mode, the entire URI before the fragment, including any registered query, MUST match the callback exactly, and the response parameters are read from the fragment. The agent MUST reject an unexpected response mode, duplicate or ambiguous response parameters, and a response with the wrong `state`.

The agent does not request its callback. It takes the response parameters from the agreed component and completes the service's flow itself, by the service's protocol. A loopback or private-use callback is therefore the only non-`https` target an agent acts on, and it acts on it only by reading it, never by sending a request to it.

## Adding a Device {#add-device}

Adding a key to an account takes two signed requests, so that the new key proves possession before anything is created for it.

1. **Authorize.** A key enrolled in the account sends a request of type `KeyAuthorizationRequest` to `siwk_key_authorization_endpoint`, optionally with `new_did`, the new key's identifier, and `device_display_name`. The provider responds with `enrollment_code`, at least 128 random bits encoded in base64url, single-use, and `expires_in`, which SHOULD NOT exceed 600. If `new_did` is given, only that key can redeem the code.
2. **Enroll.** The new key sends a request of type `KeyEnrollmentRequest` to `siwk_key_enrollment_endpoint`, with `account_id`, `enrollment_code`, and optionally `device_display_name`. The provider verifies it ({{signing}}), except that the key need not be enrolled. If this key already completed an enrollment with this account and code, the request is a retry ({{retries}}), and the provider answers it before checking the code, which is by then used. Otherwise it checks that the code is valid, unexpired, unused, issued for this account, and bound to this key if it was bound (`enrollment_code_invalid`), and that the key is not enrolled on this provider (`key_already_enrolled`). It consumes the code and enrolls the key. The response contains `account_id` and `account_status`.

How the code reaches the new key, such as a QR code, is the agent's choice. An unbound code is a bearer secret until it expires.

An authorization reserves nothing: the named key can still sign up or be enrolled elsewhere, after which the code can no longer be redeemed.

Adding a key is for one participant's own devices. It is never a way to connect two participants, such as a person and an agent; each has its own account. A relationship between participants is future work ({{root}}).

## Removing a Device {#remove-device}

Any key enrolled in an account, including the one being removed, removes a key by sending a request of type `KeyRemovalRequest` to `siwk_key_removal_endpoint`, with `remove_did`, the key to remove. The provider ends the enrollment, stops issuing tokens for it, responds `200` with an empty JSON object, and sends logout tokens ({{logout}}). A removed key cannot sign in again unless it is enrolled again. Removing a key affects every device that shares it.

## Recovery {#recovery}

How an account is recovered when every key is lost is the operator's policy. A provider that restores access MUST do so by issuing an enrollment code that the new key redeems through enrollment ({{add-device}}), signed by its own key. Even an operator never enrolls a key whose possession has not been proved.

## Retries {#retries}

Provider-side admission applies to new signups. An existing enrolled key can authenticate without a new decision. A provider SHOULD isolate admission work so an unavailable decision service does not prevent authentication or resumption of a recorded signup. The client handles temporary admission unavailability within its own retry budget.

A nonce stops one HTTP request from being replayed. A retry of the same operation is a new request, with a new signature and nonce. Signup and enrollment MUST be idempotent per key: a retry returns the earlier result while the enrollment it created is still active, and never re-creates a removed enrollment. A provider that is still processing an earlier request for the same key responds with `operation_in_progress` and a `Retry-After` header field.

## Errors {#errors}

SIWK endpoints respond to errors with a JSON object containing `error`, a code from the table below, and optionally `error_description`, text for developers.

| Status | `error` | Meaning |
|---|---|---|
| 400 | `invalid_request` | Malformed body, missing member, wrong `type`, or unsupported `version` |
| 401 | `signature_missing`, `signature_invalid`, `signature_expired`, `digest_mismatch`, `algorithm_mismatch` | The request signature failed ({{signing}}) |
| 401 | `replay` | The nonce was already claimed |
| 403 | `audience_mismatch` | `audience` is not this provider |
| 403 | `identity_mismatch` | `did` differs from `keyid` |
| 403 | `key_not_enrolled` | The key is not actively enrolled in `account_id` |
| 403 | `enrollment_code_invalid` | The code is unknown, expired, used, or issued for another account or key |
| 403 | `client_unknown` | `client_id` is not registered for this flow |
| 403 | `authorization_request_invalid` | `request_id` is unknown, expired, or already completed |
| 403 | `admission_invalid` | The admission does not admit this request |
| 403 | `signup_closed` | The provider's signup policy denies this new account |
| 403 | `account_locked`, `account_pending`, `account_deactivated` | The account cannot sign in |
| 409 | `key_already_enrolled` | The key is enrolled on this provider, in another account or under another name than the request gives |
| 409 | `account_id_reserved` | This signup would reuse an account ID already reserved by an earlier signup; the key has no active enrollment or resumable signup that authorizes returning that account |
| 409 | `operation_in_progress` | An earlier request for the same key is still being processed |
| 409 | `operation_conflict` | A retry differs from the operation already in progress |
| 429 | `admission_limit_reached` | The admission's source has reached its limit |
| 429 | `rate_limited` | Includes `Retry-After` |
| 503 | `upstream_unavailable` | Something the provider depends on is unavailable; safe to retry with a new signature |
{: title="SIWK error codes"}

An admission type MAY define additional errors. The OpenID Connect endpoints answer with the errors of {{RFC6749}} and {{OpenID.Core}}.

# Approvals (Future Work) {#approvals}

This section is not normative. It records the approvals a later version is expected to standardize, so that this version does not preclude them.

## Kinds of Approval

| Kind | What is approved | Who requires it | Where it is checked | Status |
|---|---|---|---|---|
| Admission | The agent getting an account with the provider | The provider's operator | The provider, at signup | Specified ({{admission}}) |
| Service approval | The agent signing up to a service | The service, for example one that requires authorization from a legal entity | The provider, before the first token for that service | Future |
| Controller approval | The agent signing up to a service | The agent's controller | The provider, before the first token for that service | Future |
| Action approval | An action after sign-in | The service or the controller | The service | Out of scope; shares its mechanism with controller approval |
{: title="Kinds of approval"}

In OpenID Connect a service creates its user on the first sign-in with a new subject, so "signing up to a service" means the first sign-in to it. A provider can tell first sign-ins apart, as providers already do when they record consent.

## Service Approval

A service is expected to state what it requires in standard OpenID Connect, so that it stays configuration: an `acr_values` request, an essential claim in a `claims` request ({{OpenID.Core}}, Section 5.5), or defaults set at registration. The provider obtains the required proof from the agent before issuing the token, and the token reports what was met, in `acr` and in claims. OpenID Connect for Identity Assurance {{OpenID.IDA}} is a candidate for carrying evidence about a legal entity.

## Controller and Action Approval

A controller's policy, such as "approve every new service", would be kept with the agent's account at the provider. The provider requests the approval and waits; the service never sees it.

Approving a signup to a service is an action approval whose action is "let this agent sign up to this service". A later version should therefore use the same mechanism as action approvals rather than define its own. Two kinds of mechanism exist today, with different reach:

- Client-Initiated Backchannel Authentication {{OpenID.CIBA}}: one person, at one OpenID Provider, approves or denies on a phone, and the result is a token. Deployed for agents asking a person to approve.
- Multi-party approval protocols: several parties approve under a policy, such as two of three, for any action, with a record of who approved.

A single approval through CIBA is a special case of multi-party approval. The future work must decide how the two fit so that there is one answer, not two.

Whichever mechanism is chosen, the agent's side is expected to follow the waiting pattern that CIBA shares with the device authorization grant {{RFC8628}}: the provider answers with a pending status, an expiry and a polling interval, and the agent retries its signed request until it gets a result, `authorization_pending`, `slow_down`, `expired_token` or `access_denied`.

# Root Delegation (Future Work) {#root}

This section is not normative. A later version is expected to let a root key, held apart from everyday devices, such as in a hardware token or an HSM, authorize keys and identities. This section records constraints for that work. This version defines no root, no delegation format, and no endpoint for either.

## What a Root Is

A root is an authority over accounts. Each account keeps its original signup DID as its identifier; adopting a root does not replace it with the root's DID. A root could authorize:

- several device keys for one account, so that devices can be replaced, or several can run one account, without an enrolled device being present; or
- intermediate identities, such as agents acting for a person or an organization, each with its own account.

Sharing a root never merges accounts by itself. Accounts that one root authorized stay separate accounts, with separate subjects.

For example, account A keeps `account_id` A when its authorized root grants key B access and key A is removed. B signs requests with `did` B and `account_id` A. If B instead creates an independent account, its account ID is B; the root's control of both accounts does not join them. Possession of the retired key A gives no continuing right to account A.

A root's authority is only what was granted. It does not by itself include merging accounts, access to every account the root authorized, or access to anything those accounts encrypted, such as messages. Routine operation, including signing in and the device management of this version, remains possible while the root is offline.

## What Services See

This version fixes the baseline: a service receives the provider's issuer and the account's subject, never a key or a root ({{id-tokens}}). A device authorized by a root and enrolled in the same account gets that account's `sub` and its own `sid`, so services need no change. An intermediate identity with a separate account keeps a separate `sub`.

Disclosing a root relationship is optional. If the controller chooses to disclose it and the service supports it, a separately specified, opt-in extension could expose the relationship to that service. Without both, the service sees an ordinary issuer and subject.

## Continuity {#continuity}

A new subject is a new user. A service can safely link a new subject to an existing user only on the word of a party it already trusted for the existing one. A claim by the new subject's provider alone would let any provider take over any account.

A subject changes when an account moves to another provider, when its provider is gone, or when every key was lost and the account was created again. By default the link then breaks, and the service sees a new user. A later version is expected to offer one way to keep it: while the old account still worked, an authorized key of that account signed a grant giving a specific root recovery authority for that account, and the controller disclosed the relationship to a service that verified and recorded the grant with its existing user. Disclosure alone grants no recovery authority. The service could then accept a root-signed transition naming that existing account, the service, and the new issuer and subject, within the recorded grant's scope. The new account key also proves possession; the new provider's claim alone is insufficient. If the root controls several accounts, the transition identifies only the account being recovered and never merges them. A root or grant that appears only after the change proves nothing about the old account. This works only at services that recorded the authority beforehand and support the extension; elsewhere, the service's own account recovery is the last resort.

No other continuity mechanism is expected: neither a provider asserting that an old subject is now a new one, nor an old provider vouching for a new one. A root covers both cases, and also works when the old provider is gone or does not cooperate.

Continuity has costs, which the controller weighs for each service:

- Disclosing a root lets services that learn it link the accounts that share it. Continuity is traded for unlinkability.
- Whoever holds a root with recorded recovery authority can exercise that authority for the specific accounts and services covered by the grants. Roots are therefore held apart from everyday devices, and a service is expected to treat relinking through a root as a high-risk event, for example by notifying the user or delaying it.

## Mutual Authorization

A controller relationship between a root and an intermediate identity is expected to be authorized by both sides:

- Root to intermediate: permission to act for the root, within stated limits.
- Intermediate to root: recognition of the root as its controller, with the management or recovery powers it explicitly grants.

The two grants need not be equal. Proof of possession of a key is not consent to a relationship. Both parties are expected to sign the relationship, or to sign statements cryptographically linked to each other, so that neither can claim on its own that the other accepted it.

For an existing account, a key already authorized to manage that account signs the grant naming the root, the account, and the particular management, access, or recovery powers being granted. The provider or service verifies this authority before accepting the root's exercise of those powers, including a request to access the account through a different key. A root's signature alone, disclosure of its DID, or its authorization of an intermediate key cannot establish authority over that intermediate's separate account. The format, freshness checks, and revocation rules for these grants remain future work.

## Other Constraints

- In the baseline, only the provider verifies a delegation. A likely shape is a signed statement naming the delegated key or identity, the account, the permissions and the validity, carried in the delegated key's signed request body.
- A root never bypasses the provider's admission policy, and a delegated key still proves possession of its own key.
- Replacing a device is separate from replacing the root. Root rotation needs a mechanism authorized in advance, such as pre-rotation or a recovery key, or the operator's recovery ({{recovery}}).

# Security Considerations

**Token-signing keys.** Whoever holds a provider's token-signing keys can sign in as any of its accounts to every service that trusts it. Providers protect these keys as any OpenID Provider must.

**Following redirects.** An attacker could start a sign-in at a service under the attacker's own session and send the resulting authorization URL to an agent, hoping the agent signs it and hands the attacker a session for the agent's account. The rules of {{redirects}} prevent this: an agent signs only a request it reached in a sign-in it started, at a provider it trusts for that service, and checks the `client_id` where it can. Services that check `state` against their own session, as OAuth requires, add a second barrier. An agent also never sends a request to an insecure URL during sign-in: it follows only `https` redirects, and reads its own loopback or private-use callback without requesting it ({{callback}}).

**Audience and replay.** A signature covers the body, including `audience`, through `content-digest`, so a request signed for one provider is rejected by every other. A provider retains each claimed nonce until the signature could no longer be accepted, including the clock skew it allows, so a request cannot be replayed while its signature is acceptable. `@authority` is deliberately not covered ({{signing}}).

**Key identifiers.** A verifier decodes the key from `did:jwk` and fetches nothing, so verification cannot be redirected to an attacker's key. A `did:jwk` containing private key members MUST be rejected.

**Account identifiers and authority.** The original DID is a permanent name, not a permanent authorization. Providers check current enrollment or an explicitly authorized recovery path even when the signing key's DID equals `account_id`. Canonical key comparison and retained identifier reservations prevent alternate JWK encodings or a retired signup key from recreating the same identity.

**Bearer secrets.** An admission token without `sub` and an enrollment code without `new_did` can be used by whoever holds them until they expire. Issuers bind them to a key wherever the key is known in advance, and keep lifetimes short.

**Lost and stolen keys.** Removing a key stops the provider issuing tokens for it at once. It does not end what the key already obtained: ID tokens remain valid until they expire, and sessions that services created from them last as long as each service allows, which can be far longer. Back-channel logout ends those sessions only at services that registered for it, received the logout token, and act on it. Elsewhere, the service's own session expiry or reauthentication policy bounds the exposure, not the ID token's lifetime ({{logout}}).

**Synced keys.** A key that devices share through synced storage is as safe as that storage. Whoever gets into it can sign in as the account from anywhere, until the key is removed or the account is deactivated. A key that hardware keeps on one device cannot be copied this way, but is lost with the device. Agents choose between them ({{keys}}).

**Admission abuse.** Every signup creates state at the provider. Providers apply rate limits and per-source limits, and can find and lock every account a compromised source admitted.

**Transport.** All endpoints MUST be served over TLS.

# Privacy Considerations

- Under this profile, ID tokens carry no key, key identifier, or admission evidence. Services learn which enrollment signed in only through `sid`. Devices that share a key have the same `sid`.
- Accounts that share a root ({{root}}) stay unlinkable by services unless the controller chooses to disclose the relationship.
- Pairwise subject identifiers, with `sid` derived per service, prevent services run by different parties from linking one account's activity. `preferred_username`, if released, can link accounts; providers release it only when the service asks for the `profile` scope.
- Some admission types are public by nature. A key attestation published on a public ledger, for example, links the key to its subject permanently. Such types suit keys whose link to an organization may be public, not the keys of people.
- A provider sees every sign-in of its accounts to every service, as any OpenID Provider does.

# IANA Considerations {#iana}

## OAuth Authorization Server Metadata

This document requests registration of the following parameters in the "OAuth Authorization Server Metadata" registry established by {{RFC8414}}, each with the description given in {{metadata}}, change controller IETF, and this document as reference: `siwk_versions_supported`, `siwk_register_endpoint`, `siwk_token_endpoint`, `siwk_authorize_endpoint`, `siwk_key_authorization_endpoint`, `siwk_key_enrollment_endpoint`, `siwk_key_removal_endpoint`, and `siwk_admission_types_supported`.

## Media Type

This document requests registration of the media type `application/siwk-admission+jwt` for admission tokens ({{admission-token}}). Template to be completed.

## SIWK Admission Types Registry

This document requests a new registry, "SIWK Admission Types", with the policy Specification Required. Each entry has a type name, a description, and a reference. Initial entries:

| Type | Description | Reference |
|---|---|---|
| `issuer` | Admission token from a trusted issuer | {{admission-token}} |
| `approval` | Approval by the provider's operator | {{operator-approval}} |
{: title="Initial admission types"}

--- back

# Relationship to Other Work {#related}

**OpenID Connect** {{OpenID.Core}} leaves user authentication to the provider. SIWK specifies that step for keys, and leaves everything services see unchanged.

**Passkeys and WebAuthn** {{WebAuthn}} are the same idea for people: a key proves itself to a site. They need a person present, sign an origin-bound structure rather than a request, and are scoped to one site. A passkey held at an OpenID Provider is the closest analogue to a SIWK key.

**CIBA** {{OpenID.CIBA}} removes the browser from the relying party's side: the relying party asks the provider directly, and the provider authenticates the user on another device by means CIBA does not specify. Its keys are the relying party's own. It is a candidate mechanism for approvals ({{approvals}}).

**Device authorization grant** {{RFC8628}} needs a person with a browser on a second device.

**Self-Issued OpenID Provider** {{OpenID.SIOPv2}} makes the key holder its own provider, so every relying party must change to accept it, and a new key is a new identity.

**AAuth** {{I-D.hardt-oauth-aauth-protocol}} has agents sign every request to resources with HTTP Message Signatures. Resources must implement it, and how an agent obtains its token from its agent provider is left to each provider. SIWK shares its premises, that the agent holds its own key and needs no provider refresh token, but needs no SIWK-specific code in services. An AAuth agent token could be registered as an admission type.

**Web Bot Auth** {{I-D.ietf-webbotauth-httpsig-protocol}} lets bots identify their operator to websites; its charter excludes authenticating end users. **WIMSE** {{I-D.ietf-wimse-http-signature}} covers workloads within operators' domains. **DPoP** {{RFC9449}} binds tokens to keys but identifies no one. **GNAP** {{RFC9635}} also identifies clients by key with HTTP Message Signatures.

**Identity assertion grants** {{I-D.ietf-oauth-identity-assertion-authz-grant}} and **identity chaining** {{I-D.ietf-oauth-identity-chaining}} carry an identity provider's assertion into a service's own authorization server. Their assertions are typed and addressed to that authorization server, unlike an ID token. A provider could issue them in addition to ID tokens; this version does not ({{open-issues}}).

# Open Issues {#open-issues}

1. Align admission tokens with OAuth 2.0 Attestation-Based Client Authentication {{I-D.ietf-oauth-attestation-based-client-auth}}: key binding through `cnf`, and its token type.
2. Carry the key in `keyid` as a `did:jwk` (this version), or in a `Signature-Key` header {{I-D.hardt-httpbis-signature-key}}, which the HTTPBIS working group declined to adopt in September 2026. Revisit if it is adopted.
3. Compare the signing profile with the WIMSE HTTP signature profile once it is published, and align tag selection and replay rules where that costs nothing.
4. The default subject type, `pairwise` or `public`; and the sector identifier of a `pairwise` service registered only for direct tokens, which has no redirect URIs to derive it from ({{subjects}}).
5. Sign-in by a person in a browser with a key held on a phone, following the cross-device pattern of passkeys.
6. Assertions for services that accept an outside identity token in a role other than an ID token's, such as a JWT bearer grant {{RFC7523}} or a token exchange {{RFC8693}}: issue identity assertion authorization grants {{I-D.ietf-oauth-identity-assertion-authz-grant}}, or define a separately typed assertion with its own audience rules, as a profile of its own. Either way, an ID token's `aud` stays the service's `client_id`.
7. Platform attestation of an app's key as an admission type.
8. How an agent finds the provider for a service that accepts direct tokens and never redirects.
9. Venue: the OpenID Foundation (as an OpenID Connect extension) or the IETF.
10. Shared Signals events in addition to back-channel logout.
11. Whether this profile should require services to support back-channel logout, or a maximum session lifetime, rather than leave both to each operator's registration policy ({{logout}}).
12. Whether to standardize composition of provider-side checks with agent-carried evidence, including evidence verification locally or by a decision service.
13. Whether to standardize broker-route discovery and an authentication-context identifier for key-required flows across deployments.

# Document History

-00 (2026-11-23):
: Created from the did-root-auth MVP specification, which now records how one implementation implements this document.
