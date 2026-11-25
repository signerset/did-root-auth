# Related efforts: who else is doing what did-root-auth does

Date: 2026-11-22. Research note, not normative. It informs the protocol spec planned for `specs/` and changes nothing in `docs/features/mvp/spec.md`.
Updated 2026-11-23: AAuth's and `Signature-Key`'s standing at the IETF (§2.3) and CIBA (§3.9), checked against Datatracker and the CIBA text. The protocol spec now exists as Sign-In with Key (`specs/sign-in-with-key.md`); §8 notes what it took from here.

## How to read this note

did-root-auth has five parts. Every effort below is checked against them:

- **(a) Device proof:** a device or agent proves its own key to a login service, with no person present.
- **(b) Hosted vouching:** a hosted provider vouches for those keys to unmodified OAuth 2.0 and OpenID Connect services.
- **(c) Signup admission:** deciding whether a new key may create an account.
- **(d) Device lifecycle:** adding and removing one participant's devices.
- **(e) Root delegation:** a root identity authorizes device keys, and a replacement when one is lost, while services keep seeing the same user.

Each source carries one of these marks. All were checked on 2026-11-22.

- **Read:** the primary page was opened and read.
- **Search only:** seen in a search-result excerpt; the page itself was not opened. Treat it as unverified.
- **Unverified:** could not be confirmed at all; the reason is given.

Verdicts use three words: **adopt** (use it as is), **align** (match its shapes or cite it, without depending on it), **stay different** (and why).

**Short answer.** No one does all five. Part (a) is crowded, but every solution sends the proof straight to the resource, so the resource must change. Part (b) exists only for a person in a browser, or inside one vendor. Nothing standardizes (c), and (e) is solved only in closed ecosystems where every verifier must understand it. The closest single design is AAuth, an individual IETF draft that requires services to implement it. Details, the coverage table, and the full answers are at the end.

## 1. What changed since §4.1 was written

§4.1 covered workload identity federation, RFC 7523 and RFC 8693 in identity products, ID-JAG and MCP Enterprise-Managed Authorization, upstream OpenID Connect login, and GNAP. Rechecked:

- **ID-JAG** (`draft-ietf-oauth-identity-assertion-authz-grant`): still revision -06 of 31 October 2026, an oauth working-group document with no IESG action yet. §4.1 is current. [Datatracker](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/) (Read).
- **Identity chaining** (`draft-ietf-oauth-identity-chaining-17`, 19 July 2026): not in §4.1, and now in the RFC Editor queue (approved; IANA actions pending). It standardizes token exchange in one domain producing a JWT authorization grant for another, which is the same shape as flow 1's token presented as an RFC 7523 assertion (§7.12). Cite it beside ID-JAG once it is published. [Datatracker](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-chaining/) (Read).
- **Keycloak:** §4.1 calls its JWT Authorization Grant "a preview in 26.5". That is stale: Keycloak 26.6.0 (8 April 2026) says "JWT Authorization Grant is promoted from preview to supported." The 26.7 release notes list the identity-assertion grant as experimental, and the latest release line is 26.8. [26.6.0 release post](https://www.keycloak.org/2026/04/keycloak-2660-released) (Read); [release notes](https://www.keycloak.org/docs/latest/release_notes/index) (Read, table of contents only for 26.7 and 26.8).
- **MCP Enterprise-Managed Authorization:** reported stable in June 2026 and promoted to an official extension in the MCP authorization revision of 28 July 2026, with Anthropic (generally available 24 August 2026), VS Code (preview), Atlassian Rovo and agentgateway named as adopters. [MCP blog](https://blog.modelcontextprotocol.io/posts/enterprise-managed-auth/), [WorkOS](https://workos.com/blog/enterprise-managed-auth-ga-mcp-server-builders) (Search only: unverified).
- **Matrix Authentication Service (MAS):** upstream login is still the OpenID Connect authorization-code flow only. For its own clients MAS supports the authorization code, device authorization (RFC 8628) and client credentials grants, with RFC 7523 only as a client-authentication method; it has no token-exchange or JWT-bearer grant. §4.1's statement holds. RFC 8628 being in MAS matters to §18, which names it as a candidate for root approval. [Upstream providers](https://element-hq.github.io/matrix-authentication-service/setup/sso.html), [grants](https://element-hq.github.io/matrix-authentication-service/topics/authorization.html) (Read).
- **Workload identity federation:** nothing that changes the design. New consumers: model API vendors now accept SPIFFE JWT-SVIDs through workload identity federation ([OpenAI](https://developers.openai.com/api/docs/guides/workload-identity-federation/spiffe), [Anthropic](https://platform.claude.com/docs/manage-claude/wif-providers/spiffe); Search only). That strengthens "present a signed identity token directly" as the headless pattern.
- **GNAP:** no adoption change found. RFC 9767 (GNAP resource-server connections, April 2025) joined RFC 9635; a 2025 survey counts about ten implementations, none mainstream. [RFC 9767](https://www.rfc-editor.org/rfc/rfc9767.html), [CIAM Weekly](https://ciamweekly.substack.com/p/gnap-for-mcp-authorization) (Search only).
- **Not rechecked:** AWS STS, Google Cloud, Azure, Vault, Kubernetes, Ory Hydra, PingAM, Auth0 Custom Token Exchange, GitLab, Grafana, Nextcloud.

## 2. Agent and bot identity at the IETF

### 2.1 Web Bot Auth (IETF webbotauth working group)

- **Standardizes:** bots and agents sign outbound HTTP requests with RFC 9421, name their key directory in a `Signature-Agent` header, and publish keys as a JWKS at `/.well-known/http-message-signatures-directory`, so a website can tell which operator sent a request.
- **Status:** working group active; charter `charter-ietf-webbotauth-01` approved. The main document is `draft-ietf-webbotauth-httpsig-protocol-01` (29 October 2026, Cloudflare and Google authors). It now contains the key directory (its §5.5.1) and the well-known URI (§8.1). The separate directory drafts are replaced and expired: `draft-meunier-http-message-signatures-directory-05` and `draft-meunier-webbotauth-httpsig-directory-00`. The charter's milestones for sending its standards-track documents to the IESG were 30 April 2026; the protocol draft has not reached the IESG.
- **Charter scope:** crawlers, link checkers and AI agents acting for users are in. Out of scope, among others: "authenticating the end user", HTTP APIs and agent-to-agent traffic, and reputation. It identifies a bot's operator, not an account.
- **Backers and adoption:** Cloudflare verifies signed bots and agents (an operator registers through its bot submission form; Cloudflare does no nonce validation and still cites the older individual drafts). Visa's Trusted Agent Protocol, launched October 2025, is built on RFC 9421 and aligned with Web Bot Auth; Mastercard Agent Pay and American Express are reported to use it (Search only).
- **Covers:** (a) partly: a key proves itself with no person present, but to websites, and the key stands for an operator, not one device. (c) partly: a key listed in a domain's directory is admission evidence, which is how §7.2's later `web-bot-auth` mode uses it. Nothing else.
- **Verdict: align.** Keep the later admission mode, and cite `draft-ietf-webbotauth-httpsig-protocol` rather than the replaced directory draft. Do not replace §6 with Web Bot Auth's profile: its keys are per operator domain, and its main deployment skips the nonce check did-login relies on.
- **Sources:** [working group](https://datatracker.ietf.org/wg/webbotauth/about/), [protocol draft](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/), [replaced directory draft](https://datatracker.ietf.org/doc/draft-meunier-http-message-signatures-directory/), [Cloudflare docs](https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/) (modified 2026-10-08), [Visa Trusted Agent Protocol](https://developer.visa.com/capabilities/trusted-agent-protocol) (no release date shown): Read. [Visa press release](https://corporate.visa.com/en/sites/visa-perspectives/press-releases/visa-unveils-trusted-agent-protocol-for-ai-commerce.html), [Cloudflare blog](https://blog.cloudflare.com/secure-agentic-commerce/): Search only.

### 2.2 WIMSE (IETF wimse working group), including AIMS

- **Standardizes:** identity for workloads across systems: URI identifiers compatible with SPIFFE, the Workload Identity Token (a JWT) and certificate, and an RFC 9421 profile for workload-to-workload requests. AIMS applies WIMSE and OAuth to AI agents as best practice and defines no new protocol.
- **Status:**
  - `draft-ietf-wimse-arch-09`, 17 November 2026, Informational;
  - `draft-ietf-wimse-workload-creds-03`, 30 October 2026, Standards Track (replaces `draft-ietf-wimse-s2s-protocol`);
  - `draft-ietf-wimse-http-signature-09`, 20 November 2026, submitted to the IESG and in area-director evaluation, intended Proposed Standard;
  - `draft-ietf-wimse-aims-01`, 2 November 2026, Informational (replaces `draft-klrc-aiagent-auth`).
- **Backers and adoption:** authors from Palo Alto Networks, Zscaler, Ping Identity, Defakto Security, AWS, Okta and OpenAI. This is where enterprise agent identity is converging. SPIFFE is its deployed instance.
- **Covers:** (a) partly: the workload proves a key, but its credential comes from its own operator's trust domain after platform attestation. It does not bring a self-generated key to someone else's login service. No (b): a Workload Identity Token is not an OpenID Connect ID token. No (c), (d) or (e).
- **Verdict: align on the signature profile, stay different on identity.** `draft-ietf-wimse-http-signature` will be the first standards-track RFC 9421 profile for service authentication. Like §6, it selects the signature by `tag` and rejects several tagged signatures; unlike §6, it also covers the query and `Content-Type` (component list from a search excerpt of -08; not read in the draft). Compare the two once it is an RFC, so reviewers can reuse its security analysis. AIMS says an agent's identity is a WIMSE identifier plus OAuth; the spec should say plainly that did-root-auth differs because the agent holds its own key and needs no operator trust domain.
- **Sources:** [arch](https://datatracker.ietf.org/doc/draft-ietf-wimse-arch/), [workload-creds](https://datatracker.ietf.org/doc/draft-ietf-wimse-workload-creds/), [http-signature](https://datatracker.ietf.org/doc/draft-ietf-wimse-http-signature/), [AIMS](https://datatracker.ietf.org/doc/draft-ietf-wimse-aims/): Read (Datatracker pages; abstracts only).

### 2.3 AAuth (Dick Hardt, Hellō)

- **Standardizes:** agent-to-resource authorization. Each agent has an identifier `aauth:local@domain`, generates its own key, and signs every request with RFC 9421. Its Agent Provider issues an agent token (`typ: aa-agent+jwt`) that binds the key in `cnf.jwk`. Roles: agent, agent provider, person, person server, access server, resource. Five access modes, from agent identity alone to four-party federation.
- **Companion drafts:** `draft-hardt-httpbis-signature-key-09` (13 September 2026, co-authored with Cloudflare's Web Bot Auth editor) carries keys in a `Signature-Key` header, including a `jkt-jwt` scheme where a hardware key signs a JWT naming an ephemeral key. `draft-hardt-aauth-bootstrap-02` (28 September 2026, Informational) describes how an agent first gets an agent token: hosted agents log in to the provider, mobile agents use App Attest or Play Integrity with a Secure Enclave or StrongBox key, self-hosted agents publish a JWKS. A durable key anchors enrollment and signs only at refresh; an ephemeral key goes in each token.
- **Status:** `draft-hardt-oauth-aauth-protocol-11`, 25 September 2026, individual draft, intended Standards Track, not adopted by any working group. Its Datatracker history (checked 2026-11-23): first submitted as `draft-hardt-aauth-protocol` on 2 April 2026 and renamed with `oauth` in the name on 29 April 2026, which points at the OAuth working group without being adopted by it; no stream, working group, adoption call, or meeting session; discussion on the author's GitHub. The OAuth working group lists it only as a related document.
- **`Signature-Key` failed adoption:** HTTPBIS issued a call for adoption on 12 February 2026 and recorded on 7 September 2026 that the working group "doesn't have consensus to adopt at this time". SIWK therefore keeps the key in `keyid` (spec D20; SIWK open issue 2).
- **A second draft with the same name:** `draft-rosenberg-oauth-aauth-02`, "Agentic Authorization OAuth 2.1 Extension", 1 November 2026, by a different author. Not yet read.
- **Backers and adoption:** one author. No implementations are named in the parts read; §16 (implementation status) was not read.
- **Covers:** (a) yes. (b) no: a resource must implement AAuth (its challenges and resource tokens); the draft issues no ID tokens and borrows only OpenID Connect claim names. (c) no: bootstrap is left to each platform. (d) no device enrollment. (e) no: the bootstrap draft says rotating the durable key "produces a new agent identity". It appears to issue no refresh tokens (from a summary of §7.9; Unverified verbatim).
- **Verdict: stay different on the service side, align on details, and watch it.** It is the closest whole design: same signatures, same "the agent holds the key", same refusal of refresh tokens. did-root-auth's advantage is that services change nothing. Worth taking: the durable-plus-ephemeral key pattern for §18, and App Attest or Play Integrity as a later admission mode. If a working group adopts AAuth, decide whether did-login accepts AAuth agent tokens as admission or issues them.
- **Sources:** [AAuth Datatracker](https://datatracker.ietf.org/doc/draft-hardt-oauth-aauth-protocol/), [AAuth -11 text](https://www.ietf.org/archive/id/draft-hardt-oauth-aauth-protocol-11.html) (two sections read verbatim, the rest through summaries), [signature-key](https://datatracker.ietf.org/doc/draft-hardt-httpbis-signature-key/), [bootstrap](https://datatracker.ietf.org/doc/draft-hardt-aauth-bootstrap/): Read.

### 2.4 Attenuated Delegation Profile (`draft-hamr-oauth-agent-delegation`)

- **Standardizes:** an `Agent-Delegation` HTTP header that carries a chain of delegation links, each of which may only narrow scope, conditions ("floors") and expiry, bound to an RFC 9421 signature.
- **Status:** revision -04, 15 November 2026, individual draft by one independent author (replaces `draft-hassan-oauth-agent-delegation`). §18.2 cites -04, which is current.
- **Adoption:** none found.
- **Covers:** (e) partly: delegation chains, but nothing for replacing a lost device or recovering the root.
- **Verdict: stay different for now.** Under D18 only did-login verifies a delegation, so it needs no cross-vendor format; a single root-signed JWS naming the device is enough. Revisit only if root delegations must be verified across deployments. A WIMSE draft takes the same attenuation approach with RFC 9396 and JWT access tokens (`draft-asor-wimse-agent-delegation-chain-03`, October 2026).
- **Sources:** [Datatracker](https://datatracker.ietf.org/doc/draft-hamr-oauth-agent-delegation/): Read. [asor draft](https://datatracker.ietf.org/doc/html/draft-asor-wimse-agent-delegation-chain-03): Search only.

### 2.5 Other individual agent-identity drafts

`draft-sharif-openid-agent-identity` (agent claims in ID tokens, -00 of 26 March 2026), `draft-ni-wimse-ai-agent-identity-03`, `draft-araut-oauth-transaction-tokens-for-agents-02`, `draft-fane-opena2a-aip-01`, and the expired `draft-gudlab-agentid-protocol`. None is adopted, and none covers (a)–(e) beyond claims or best practice. **Verdict: ignore unless one is adopted.** The volume is itself the finding: the IETF has many agent-identity drafts and no adopted one that signs an agent in to an identity provider. ([sharif](https://datatracker.ietf.org/doc/draft-sharif-openid-agent-identity/), [klrc/AIMS lineage](https://datatracker.ietf.org/doc/draft-klrc-aiagent-auth/): Search only.)

## 3. OAuth and OpenID building blocks

### 3.1 DPoP (RFC 9449)

- **Standardizes:** binding OAuth access and refresh tokens to a client key; the client proves the key with a signed JWT on each request. The RFC says it "is not a client authentication method".
- **Status:** RFC, Standards Track, September 2023.
- **Adoption:** wide among authorization servers; atproto OAuth requires it (from memory and search results; not rechecked per vendor).
- **Covers:** none of (a)–(e): it proves that whoever presents a token holds a key, not who the key belongs to.
- **Verdict: stay different.** A device's RFC 9421 signature already binds the whole request to did-login. A service could bind its own session to the device key with DPoP, but only if did-login's token named the key (`cnf.jkt`), which breaks §7.12's rule that tokens carry no key or dID. Leave it out unless a service needs it.
- **Source:** [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html): Read.

### 3.2 OAuth 2.0 Attestation-Based Client Authentication

- **Standardizes:** a Client Attester issues a key-bound attestation JWT about one client instance; the instance proves the key on each request. The attester does not learn where the attestation is used.
- **Status:** `draft-ietf-oauth-attestation-based-client-auth-12`, 13 October 2026, oauth working group, working-group consensus, waiting for the shepherd write-up: close to the IESG.
- **Backers:** MATTR, Bundesdruckerei and SPRIND authors; driven by EU digital identity wallets.
- **Covers:** (c) in shape: §7.2's `issuer` admission token with `sub` set to the dID is a key-bound attestation from a trusted issuer. (a) partly.
- **Verdict: align.** Model the `issuer` admission token on this format: key binding through a `cnf` claim, and its JWT type. Issuers then get an existing format, libraries, and a security review. The draft defines client authentication to an authorization server, not admission, so did-root-auth still defines what the attestation admits.
- **Source:** [Datatracker](https://datatracker.ietf.org/doc/draft-ietf-oauth-attestation-based-client-auth/): Read.

### 3.3 OAuth 2.0 for First-Party Applications

- **Standardizes:** an Authorization Challenge Endpoint so a native first-party app can complete authorization without a browser, with a redirect only as fallback.
- **Status:** `draft-ietf-oauth-first-party-apps-04`, 1 July 2026, oauth working group, working-group consensus, waiting for the write-up.
- **Covers:** none of (a)–(e) directly. Related to flow 2's browserless completion (§7.12).
- **Verdict: stay different, and cite it.** It works between an app and its own authorization server; in flow 2 the device is not did-login's OAuth client, so it does not fit. It does show the OAuth working group accepts browserless completion as legitimate.
- **Source:** [Datatracker](https://datatracker.ietf.org/doc/draft-ietf-oauth-first-party-apps/): Read.

### 3.4 Self-Issued OpenID Provider v2 (SIOPv2)

- **Standardizes:** the user's own wallet acts as the OpenID Provider and signs its own ID token, with `sub` derived from its key or a DID. It replaced the DIF/OpenID "Self-Issued OpenID Connect Provider DID Profile".
- **Status:** draft 13, 28 November 2023. No later published draft; an editor's draft is still built from GitHub, with no releases. Stalled: OpenID4VP reached Final without it.
- **Covers:** (a) partly: a key signs the token, but a relying party must be changed to accept self-issued tokens. No (b)–(e).
- **Verdict: stay different, and name it as the rejected alternative.** It is the "no hosted provider" design, and it did not get adoption because relying parties must change. did-login exists to avoid exactly that.
- **Sources:** [SIOPv2](https://openid.net/specs/openid-connect-self-issued-v2-1_0.html), [repository](https://github.com/openid/SIOPv2): Read.

### 3.5 OpenID for Verifiable Presentations 1.0

- **Standardizes:** presenting verifiable credentials to a verifier over OAuth.
- **Status:** Final, 9 July 2025 (OpenID Digital Credentials Protocols working group). EU digital identity wallets drive adoption.
- **Covers:** (c) possibly: a credential, such as "verified business", could admit a signup. Not (a): it presents credentials; it does not sign a device in.
- **Verdict: later admission mode, if wanted.** Nothing to adopt now.
- **Source:** [OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html): Read.

### 3.6 OpenID Foundation AI Identity Management Community Group

- **What it is:** a community group chaired from CrowdStrike and AWS. It published the whitepaper "Identity Management for Agentic AI" in October 2025 and answered a NIST request for information in March 2026. Its page puts protocol development out of scope: "Any such protocol work will be deferred to an OIDF or liaison working group."
- **Covers:** none of (a)–(e).
- **Verdict:** read the whitepaper as a problem statement before writing the spec; nothing to align with.
- **Sources:** [group page](https://openid.net/cg/artificial-intelligence-identity-management-community-group/): Read. [Whitepaper announcement](https://openid.net/new-whitepaper-tackles-ai-agent-identity-challenges/), [arXiv](https://arxiv.org/abs/2510.25819): Search only.

### 3.7 OpenID Federation 1.0

- **Standardizes:** trust chains between OpenID Providers and relying parties, so trust is established through signed statements instead of manual registration.
- **Status:** Final, 17 February 2026.
- **Covers:** none of (a)–(e). Relevant later to §18.4's question of presenting a root identity across deployments, and as an alternative to operator-configured service registrations (§7.12).
- **Verdict:** later; not needed for the MVP.
- **Source:** [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html): Read.

### 3.8 Authentication method values (a citation fix)

§7.12 cites RFC 8176 for `amr: ["pop"]`. IANA's registry shows `pop` ("Proof-of-possession of a key") was registered by OpenID Connect Extended Authentication Profile (EAP) ACR Values 1.0, not by RFC 8176. RFC 8176 registers `hwk` (hardware-secured key) and `swk` (software-secured key). The value is right; the citation is wrong. `hwk` would be accurate only when an attestation proves a hardware key (for example App Attest for a Secure Enclave key); without one did-login cannot tell, so `pop` stays the right default. Sources: [IANA registry](https://www.iana.org/assignments/authentication-method-reference-values/authentication-method-reference-values.xhtml) (Read), [EAP ACR Values 1.0](https://openid.net/specs/openid-connect-eap-acr-values-1_0.html) (named by the registry; not opened).

### 3.9 Client-Initiated Backchannel Authentication (CIBA)

- **Standardizes:** a relying party asks the OpenID Provider directly, with no browser redirect, to authenticate a user it names by a hint. The OP returns an `auth_req_id` with `expires_in` and `interval`, authenticates the user on a separate "authentication device", usually a phone, and delivers tokens by poll, ping, or push. While waiting, the client gets `authorization_pending` or `slow_down`, and finally a token, `expired_token`, or `access_denied`. A `binding_message` is shown on both devices so the person can tell the requests apart.
- **Where the keys are:** only on the relying party's side. It authenticates as a client, with public-key methods such as `private_key_jwt` recommended over shared secrets, and may sign its request; the FAPI CIBA profile (Draft-02, 2019) requires signed requests and forbids push mode. How the user is authenticated on the authentication device is not specified: §8 says only that the OP "chooses an appropriate channel to authenticate the user".
- **Status:** OpenID Foundation Final, 1 September 2021.
- **Use for agents:** Auth0 for AI Agents uses CIBA so that an agent's backend asks a person to approve an action on their phone, describing it with `authorization_details` (RFC 9396), as one-time approvals.
- **Covers:** (a) no: no user or agent key. (b)–(e) no. It fits the approvals SIWK defers (SIWK §4): a person approving, through their own CIBA-capable provider, an agent's signup to a service or an action. Its waiting pattern, shared with RFC 8628, is the expected shape for an agent waiting on any approval.
- **Verdict: not an alternative for sign-in; a candidate mechanism for approvals.** A single CIBA approval is a special case of multi-party approval, so the approvals work must decide how the two fit.
- **Sources:** [CIBA Core 1.0](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html) (Read: §1–7 and §8–9 verbatim, the rest through a summary), [FAPI CIBA profile](https://openid.net/specs/openid-financial-api-ciba.html) (Read), [Auth0 asynchronous authorization](https://auth0.com/ai/docs/intro/asynchronous-authorization) (Search only).

## 4. Hosted providers that vouch for keys

### 4.1 Sign-In with Ethereum OpenID Provider (`spruceid/siwe-oidc`)

- **Standardizes:** nothing new. It is an OpenID Provider that signs a user in with an Ethereum wallet signature (EIP-4361) and issues ID tokens with `sub` set to the address and `preferred_username` to the ENS name.
- **Status:** open source (Rust, Apache-2.0 or MIT), Docker image 0.1.0, about 95 commits, no releases. The README says it "has not yet undergone a formal security audit". The repository links a hosted instance at `oidc.login.xyz`. Self-reported OpenID conformance: 25 of 29 basic tests.
- **Adoption:** small. An ENS DAO-governed hosted instance was proposed in 2022, and Auth0 offered SIWE as a login option (Search only).
- **Covers:** (b) yes: this is the clearest prior art for a hosted provider vouching for keys to unmodified OpenID Connect services. But it is browser-only: a person approves in a wallet through WalletConnect, and the README describes no headless flow. No (a), (c) (any address may sign in), (d) or (e).
- **Verdict: cite as prior art for (b), stay different.** Its `sub` is the key, so one key is one account. did-root-auth separates the account from its keys: one stable `sub` over many device keys, which is what makes device replacement possible.
- **Sources:** [repository](https://github.com/spruceid/siwe-oidc): Read. [ENS forum](https://discuss.ens.domains/t/a-credibly-neutral-sign-in-with-ethereum-identity-provider-server/11001), [Auth0](https://auth0.com/blog/sign-in-with-ethereum-siwe-now-available-on-auth0/): Search only.

### 4.2 atproto (Bluesky) OpenID Connect bridges

- **What they are:** community OpenID Providers, such as ATLogin and ATAuth, that sign a person in through atproto OAuth and issue OpenID Connect tokens. atproto's own auth spec says current OpenID Connect cannot authenticate atproto identities "in a secure and generic way".
- **Covers:** (b) for browser logins; identity rooted in `did:plc` (§7.2 below).
- **Verdict:** same lesson as siwe-oidc; community-grade, not something to depend on.
- **Sources:** [atproto auth spec](https://atproto.com/specs/auth), [ATLogin](https://at.apenwarr.ca/), [ATAuth](https://tangled.org/bkb.arcnode.xyz/atauth): Search only.

### 4.3 Tailscale `tsidp`

- **What it is:** an OpenID Connect and OAuth server inside a tailnet. It identifies the caller from the network connection (`whois`) and issues ID and access tokens to apps such as Grafana and Proxmox. OAuth token exchange exists behind a flag.
- **Status:** experimental, below 1.0; documentation last validated 10 March 2026.
- **Covers:** (b) yes, and (a) in effect: the device's network key, proven by the connection, stands in for a password. This is the nearest deployed version of "a device key proves itself and the provider vouches to unmodified services". But the identity asserted is the tailnet's user from the corporate identity provider, not the key. (c) and (d) are Tailscale's admin console. No (e).
- **Verdict: cite as evidence the pattern works;** nothing to adopt.
- **Source:** [tsidp docs](https://tailscale.com/docs/features/tsidp): Read.

### 4.4 SPIFFE/SPIRE OIDC Discovery Provider

- **What it is:** "a minimal implementation of a subset of the OIDC discovery document" that publishes a JWKS so outside verifiers can check JWT-SVIDs. It has no authorization or token endpoint (inferred from what the README lists). JWT-SVIDs are presented directly to clouds and API vendors through workload identity federation (§1).
- **Status:** SPIFFE and SPIRE are widely deployed (CNCF; not rechecked).
- **Covers:** (a) through platform attestation of where a workload runs, not a self-generated key. (b) partly: only services that accept workload identity federation, not OpenID Connect login. (c) through operator-written registration entries. No (d) or (e).
- **Verdict: align on presentation, already done in §4.1; stay different on identity.** SPIRE knows a workload by where it runs; did-login knows a device by the key it holds.
- **Source:** [README](https://github.com/spiffe/spire/blob/main/support/oidc-discovery-provider/README.md): Read.

### 4.5 Teleport Machine & Workload Identity

- **What it is:** bots join a cluster with join tokens that name a bot user and a join method (cloud identity, Kubernetes, a generic OIDC JWT, or a one-time token). Each installation is tracked as a bot instance.
- **Covers:** (c) yes, as a product: join tokens are admissions. (d) partly: bot instances resemble enrollments. (a) through the join method's proof.
- **Verdict:** a useful comparison for §7.2 admission and for operator tooling; proprietary, nothing to adopt.
- **Source:** [join methods](https://goteleport.com/docs/reference/deployment/join-methods/): Search only.

## 5. Device-bound keys

### 5.1 Passkeys, WebAuthn Level 3 and the FIDO Alliance's agent work

- **Standardizes:** passkeys prove a device-held or synced key to one relying party, normally with a user gesture, through a browser or platform API.
- **Status:** WebAuthn Level 3 became a W3C Recommendation on 25 August 2026. The FIDO Alliance announced an Agentic Authentication Technical Working Group on 28 April 2026, chaired by members from CVS Health, Google and OpenAI (vice-chairs from Amazon, Google and Okta). Its stated areas are "Verifiable User Instructions", "Agent Authentication" and "Trusted Delegation for Commerce". Google's AP2 and Mastercard's Verifiable Intent went to a separate Payments working group. No published output was found.
- **Covers:** (a) no: WebAuthn needs a person and signs an assertion bound to one relying party, not an arbitrary request (§18.4 already says so). (d) only within each relying party. (e) only as the root's approval device, with a separately defined approval proof.
- **Verdict: align for §18, stay different for device sign-in.** Root approval can be a WebAuthn assertion over a challenge derived from the delegation. Watch the FIDO agentic group: it is the best-resourced body with "agent authentication" in scope, and could produce a competing answer.
- **Sources:** [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/), [FIDO announcement](https://fidoalliance.org/fido-alliance-to-develop-standards-for-trusted-ai-agent-interactions/): Read.

### 5.2 Device Bound Session Credentials (DBSC)

- **What it is:** a W3C WebAppSec proposal in which Chrome makes a per-session key (in a TPM where available) and proves it to refresh short-lived cookies. Available to Windows users in Chrome 146 (April 2026); macOS later.
- **Covers:** none of (a)–(e): it binds one session and, by design, reveals no device identifier.
- **Verdict:** unrelated, except as evidence that "short-lived credential, re-prove a device key" is now mainstream, which supports issuing no refresh tokens.
- **Sources:** [Chrome docs](https://developer.chrome.com/docs/web-platform/device-bound-session-credentials), [Google blog](https://blog.google/security/protecting-cookies-with-device-bound-session-credentials/): Search only.

### 5.3 Microsoft Entra device registration and Primary Refresh Token; Apple Platform SSO

- **What it is:** at registration a device generates a device key and a transport key (TPM, or Secure Enclave with macOS Platform SSO) and uploads the public halves. Entra issues a Primary Refresh Token only to a request signed by the device key, and apps then receive ordinary Entra tokens. A PRT lasts 90 days and renews while the device is used.
- **Covers:** (a) yes, after registration. (b) yes: apps see standard tokens. (d) yes. (c) enterprise only: registration needs a person with an existing account or an administrator. No (e).
- **Verdict: cite as evidence the design works at scale;** nothing to adopt. It is the closest deployed system to (a), (b) and (d) together, but proprietary, tied to a human user, and built on a long-lived refresh token, the opposite of did-root-auth's choice.
- **Source:** [Primary Refresh Token](https://learn.microsoft.com/en-us/entra/identity/devices/concept-primary-refresh-token): Search only.

### 5.4 Microsoft Entra Agent ID

- **What it is:** directory identities for AI agents. An "agent identity blueprint" holds authentication settings and, in multi-instance mode, acts as a template for child agent identities.
- **Status:** generally available; the what's-new page is dated 23 October 2026 but gives no GA date.
- **Covers:** (c) and (d) for agents inside one tenant; blueprint to agent is a loose analogue of (e).
- **Verdict:** same as §5.3. Microsoft, Okta and Auth0 are solving agent identity inside their own identity providers; did-root-auth's case is the open, provider-independent version.
- **Sources:** [what's new](https://learn.microsoft.com/en-us/entra/agent-id/whats-new-agent-id), [key concepts](https://learn.microsoft.com/en-us/entra/agent-id/key-concepts): Read.

## 6. DID authentication

### 6.1 DIF DID Authentication Working Group

- **What it is:** the DIF page still lists the group, but says the work "is hosted by the Open Identity Foundation" since December 2020. Its one work item, the DID Authentication Profile for SIOP, points to SIOPv2; the older `did-siop` explainer and repository are marked outdated.
- **Covers:** none of (a)–(e) today.
- **Verdict:** nothing to align with. Its history is part of the answer: DID-based login moved into SIOPv2, which stalled (§3.4).
- **Source:** [DIF page](https://identity.foundation/working-groups/authentication.html): Read.

## 7. Root keys, delegation and succession

### 7.1 KERI (Key Event Receipt Infrastructure)

- **Standardizes:** self-certifying identifiers with pre-rotation (each key event commits to the digest of the next key) and delegated identifiers whose events the delegator must anchor ("cooperative delegation"), so a delegator can recover a compromised delegate.
- **Status: Unverified.** The ToIP specification page returned 404, and a v1.1 PDF (filename dated 21 January 2026) could not be read. ToIP's Q4 2025 report said the approval process was to finish in Q1 2026; completion is not confirmed. The mechanism summary above is from prior knowledge of earlier versions.
- **Backers and adoption:** Trust over IP (LF Decentralized Trust); GLEIF's vLEI depends on it.
- **Covers:** (e) fully, as a model: root to delegate with recovery, and root succession through pre-rotation. None of (a)–(d) for services.
- **Verdict: align conceptually, do not adopt.** KERI needs witnesses, watchers and its own encodings (CESR), and every verifier must speak it. In did-root-auth did-login is the only verifier, so a simpler model is enough.
- **Sources:** [ToIP spec](https://trustoverip.github.io/tswg-keri-specification) (404), [v1.1 PDF](https://trustoverip.org/wp-content/uploads/KERI-V1.1-2026-01-21.pdf) (unreadable): Unverified. [ToIP Q4 2025 report](https://lf-decentralized-trust.github.io/governance/project-updates/2025/2025-Q4-ToIP): Search only.

### 7.2 `did:plc` (atproto)

- **Standardizes:** a DID whose document only 1 to 5 priority-ordered rotation keys (secp256k1 or P-256) can change. A higher-priority key can override an operation signed by a lower-priority one within a 72-hour window. The atproto signing key "does not have any control over the DID identity" unless it is also a rotation key.
- **Status:** method spec v0.3.0, December 2025. Run by Bluesky through a central directory (`plc.directory`) for its accounts.
- **Covers:** (e) for root succession: a deployed answer to "the root key is lost or stolen".
- **Verdict: align.** Borrow the idea, not the method: a second, higher-priority recovery key with a time window is a concrete design for §18.4's "separate device replacement from root recovery". did-login's database can play the ordered log's role.
- **Source:** [did:plc spec](https://web.plc.directory/spec/v0.1/did-plc): Read.

### 7.3 `did:webvh`

- **Standardizes:** a `did:web`-style DID with a verifiable history log. Optional pre-rotation: when an entry sets `nextKeyHashes`, the next entry's `updateKeys` must each hash to one of those values.
- **Status:** DIF, v1.0 (no publication date found); the editor's draft has moved on.
- **Covers:** (e) root succession by pre-rotation.
- **Verdict: candidate root DID method** if §18 needs a root that can rotate its key and keep its DID, which `did:jwk` cannot. Relevant to OMATrust, whose default subject method is `did:web`.
- **Source:** [did:webvh v1.0](https://identity.foundation/didwebvh/v1.0/): Read.

### 7.4 Farcaster

- **How it works:** an account (fid) is controlled by a custody address, an Ethereum key. An app generates an Ed25519 "signer" key and signs a key request naming itself, the key and a deadline; the account's custody address then adds the key to the on-chain Key Registry (at most 1000 per account). The custody address can remove any signer. A separate recovery address can move the account to a new custody address; accounts created in the Farcaster app use Farcaster's recovery proxy, recovered by email. Sign In With Farcaster (AuthKit) is an app-approval flow by QR code or mobile.
- **Status:** deployed; contracts and docs current.
- **Covers:** (d) yes and (e) yes: root to device keys, with add, remove and root recovery. This is the closest deployed match to §18. (a) only for Farcaster's own messages; no (b). (c) is an on-chain registration fee, close to the later x402 mode.
- **Verdict: align, and cite it as prior art.** §18's flow, in which the root signs a request naming the device key, the requesting app and a deadline, removes the device later, and a recovery key moves the root, is Farcaster's model without the chain. Borrow the signed key request's fields.
- **Sources:** [Key Registry](https://docs.farcaster.xyz/reference/contracts/reference/key-registry), [accounts](https://docs.farcaster.xyz/learn/what-is-farcaster/accounts), [AuthKit](https://docs.farcaster.xyz/auth-kit): Read (the key-request fields come from search results; the Sign In With Farcaster signature details were not read).

### 7.5 UCAN

- **Standardizes:** delegation chains of capabilities between DIDs, with attenuation, plus invocation and revocation.
- **Status:** the README says "Version 1.0.0"; no release date found, and a search result showed a `v1.0-rc.1` tag, so the final date is Unverified. Used mainly in the IPFS and Filecoin ecosystem.
- **Covers:** (e) partly: delegation, but no succession, and every service must verify chains.
- **Verdict: stay different.** Too general for a one-link delegation that one party verifies.
- **Source:** [UCAN spec](https://github.com/ucan-wg/spec): Read.

### 7.6 SIWE ReCap (EIP-5573)

- **Standardizes:** a Sign-In with Ethereum message that delegates capabilities to a named delegatee, such as a session key.
- **Status:** Draft ERC, created 20 July 2021. WalletConnect's one-click auth uses it (Search only).
- **Covers:** (e) partly: a wallet signs a human-readable delegation to a session key.
- **Verdict: stay different;** note it as one way to carry root approval if a root ever lives in an Ethereum wallet, for example for OMATrust subjects.
- **Source:** [EIP-5573](https://eips.ethereum.org/EIPS/eip-5573): Read.

### 7.7 Nostr NIP-98 and NIP-26

- **What they are:** NIP-98 authorizes an HTTP request with a short-lived signed event naming the URL and method, sent as `Authorization: Nostr …`, with a suggested 60-second window. NIP-26 let a root key delegate event signing to another key, with kind and time conditions; it is now tagged `unrecommended`: "adds unnecessary burden for little gain".
- **Covers:** (a) for servers that understand Nostr. (e) was tried with NIP-26 and abandoned.
- **Verdict: stay different, and learn from NIP-26.** Delegation that every relay and client had to verify was a burden nobody carried. did-root-auth avoids this by verifying delegations only in did-login (D18); keep it that way.
- **Sources:** [NIP-26](https://github.com/nostr-protocol/nips/blob/master/26.md), [NIP-98](https://github.com/nostr-protocol/nips/blob/master/98.md): Read.

## 8. What this means for the protocol spec

1. **Say which gap it fills.** OpenID Connect deliberately leaves how an OpenID Provider authenticates its users to the provider. did-root-auth specifies that step for keys, with no person present. That is the shortest answer to "why not an existing standard", and the spec's introduction should give it.
2. **Fix the `amr` citation** in §7.12: `pop` is registered by OpenID Connect EAP ACR Values 1.0, not RFC 8176 (§3.8).
3. **Update §4.1:** Keycloak's JWT Authorization Grant is supported since 26.6.0; add identity chaining (`-17`, RFC Editor queue) beside ID-JAG.
4. **Cite the current Web Bot Auth document,** `draft-ietf-webbotauth-httpsig-protocol`, for the later admission mode; the directory drafts are replaced.
5. **Model the `issuer` admission token on OAuth client attestation** (§3.2): key binding by `cnf`, its JWT type.
6. **Consider platform attestation as a later admission mode** (App Attest, Play Integrity), as AAuth's bootstrap does. It proves a genuine app with a hardware key, not a person, so it suits rate limits more than identity.
7. **For §18, borrow three designs:** Farcaster's signed key request for root approval of a device; `did:plc`'s priority recovery key with a time window for root recovery; KERI and `did:webvh` pre-rotation as the alternative. Keep delegation verified only in did-login.
8. **Compare §6 with `draft-ietf-wimse-http-signature`** once it is an RFC, and align tag selection and replay rules where that costs nothing.
9. **Track AAuth and the FIDO Agentic Authentication working group.** Neither changes the MVP; either could become the default enterprises reach for.
10. **Name the rejected alternatives** and why: SIOPv2 (relying parties must change; stalled since 2023), Web Bot Auth (identifies operators to websites; its charter excludes end users and APIs), WIMSE (operator-issued workload identity), DPoP (binds tokens, identifies no one), AAuth (services must implement it).

**Taken up on 2026-11-23.** Items 1, 2, 4 and 10 are in SIWK (its introduction, §2.3, and Appendix A), and items 2–4 are applied in the MVP spec. Item 5 is SIWK open issue 1, item 6 open issue 7, item 8 open issue 3. Item 7 informs SIWK §5 (root delegation, future work). Item 9 stands.

## 9. Coverage table

Yes: covers the part. Part: covers it partly, or only in a narrow setting (noted). —: does not cover it. ?: no published output yet.

| Effort | Kind and status (2026-11-22) | (a) Device proof | (b) Hosted vouching | (c) Admission | (d) Device lifecycle | (e) Root delegation |
|---|---|---|---|---|---|---|
| did-root-auth (reference) | Proposed spec | Yes | Yes | Yes | Yes | Planned (§18) |
| Web Bot Auth | IETF WG draft -01 | Part (to websites; per operator) | — | Part (domain key directory) | — | — |
| WIMSE and AIMS | IETF WG drafts; http-signature at IESG | Part (operator-issued) | — | — | — | — |
| AAuth | Individual draft -11 | Yes | — (services must implement it) | — (left to platforms) | — | — (new key, new identity) |
| Attenuated delegation (hamr) | Individual draft -04 | — | — | — | — | Part (chains only) |
| DPoP | RFC 9449 | — (binds tokens) | — | — | — | — |
| OAuth client attestation | IETF WG draft -12 | Part | — | Part (format) | — | — |
| SIOPv2 | OIDF draft 13 (2023), stalled | Part (relying party must change) | — | — | — | — |
| CIBA | OIDF Final (2021) | — (no user or agent key) | — | — | — | — (candidate for approvals) |
| OpenID4VP | OIDF Final (2025) | — | — | Part (credential as evidence) | — | — |
| siwe-oidc | Open-source provider | — (person with wallet) | Yes (browser only) | — | — | — |
| atproto OIDC bridges | Community providers | — | Yes (browser only) | — | — | Part (via did:plc) |
| Tailscale tsidp | Experimental product | Part (network key) | Yes | Part (admin console) | Part (admin console) | — |
| SPIFFE/SPIRE | Deployed (CNCF) | Part (platform attestation) | Part (federation only) | Part (operator entries) | — | — |
| Teleport MWI | Product | Part | — | Yes (join tokens) | Part (bot instances) | — |
| Passkeys / WebAuthn L3 | W3C Recommendation (2026) | — (person present) | — | — | Part (per relying party) | Part (as approver) |
| FIDO Agentic Authentication TWG | Started April 2026 | ? | ? | ? | ? | ? |
| Entra device registration and PRT | Proprietary, deployed | Yes | Yes (Entra tokens) | Part (enterprise) | Yes | — |
| Entra Agent ID | Proprietary, GA | Part | Yes (Entra tokens) | Part (one tenant) | Yes | Part (blueprint) |
| DIF DID Auth WG | Dormant since 2020 | — | — | — | — | — |
| KERI | ToIP spec; status unverified | — | — | — | — | Yes (as a model) |
| did:plc | Deployed (Bluesky) | — | — | — | — | Part (root succession) |
| did:webvh | DIF v1.0 | — | — | — | — | Part (pre-rotation) |
| Farcaster | Deployed, on-chain | Part (own messages) | — | Part (registration fee) | Yes | Yes |
| UCAN | v1.0 (date unverified) | — | — | — | — | Part |
| SIWE ReCap | Draft ERC | — | — | — | — | Part |
| Nostr NIP-98, NIP-26 | Community specs | Part (Nostr servers) | — | — | — | Abandoned (NIP-26) |

## 10. Is anyone already doing what did-root-auth does?

**No. Not as a whole, and not as an open standard.** Every part has neighbours, and each stops at a boundary did-root-auth crosses:

- **Device proof (a) is solved many times, always pointed at the resource.** Web Bot Auth, WIMSE, AAuth and Nostr all send the signed request straight to the service, so every service must change. Nobody standardizes sending that proof to an identity provider that then speaks plain OpenID Connect.
- **Hosted vouching (b) exists only for people in browsers** (siwe-oidc, the atproto bridges) **or inside one vendor** (Entra, Tailscale).
- **The closest whole design is AAuth:** agents hold their own keys, sign every request with RFC 9421, a provider vouches for them, and no refresh tokens. It differs where adopters feel it: services must implement AAuth, admission is left to each platform, and a new key means a new identity. It is one author's individual draft.
- **The closest deployed system is Microsoft's device registration:** a device key proves itself to the identity provider, and apps get standard tokens. It is proprietary, enterprise-only, needs a person to register, and rests on 90-day refresh tokens.

**Why there is no standard.** OpenID Connect deliberately leaves "how the provider authenticates the user" to each provider. Each standards group then took a neighbouring slice: the OAuth working group took grants and clients, WIMSE took workloads inside an operator's trust domain, Web Bot Auth took bots visiting websites (its charter excludes end users and APIs), the OpenID Foundation took wallets and credentials, and FIDO took people with passkeys. "An agent's own key as the login method of an ordinary OpenID Provider" falls between those charters. The surprise is justified, but it is a gap between charters, not something everyone overlooked.

**That gap is closing.** AAuth, the FIDO Agentic Authentication working group (since April 2026) and WIMSE AIMS all circle it. Expect a competing answer within a year or two, and expect one of them, probably whatever Okta, Microsoft and Google back, to become the enterprise default.

## 11. What in did-root-auth is new?

**Not new, and that helps:** RFC 9421 signed requests, `did:jwk` keys, a provider that vouches, pairwise `sub`, back-channel logout, short tokens with no refresh (AAuth and DBSC share this), and presenting a signed identity token the way workload identity federation does. Reviewers will recognize every piece.

**New, as far as this search found:**

1. **An open, specified login method for an OpenID Provider in which a self-generated device key replaces the login page, with no person present.** This is the step OpenID Connect leaves unspecified. Microsoft does it privately; nobody publishes it.
2. **Headless completion of a standard authorization-code flow** (flow 2): the device signs the pending request and the provider shows no page, so unmodified services that only support upstream OpenID Connect login, such as MAS, GitLab or Grafana, can sign in agents. No equivalent was found (Unverified that none exists); the first-party apps draft is the nearest, and it does not fit.
3. **Signup admission as a protocol element with interchangeable modes:** issuer tokens, on-chain OMATrust Key Bindings, operator approval, and later Web Bot Auth domains and x402 payment. Nothing else standardizes admission, and the OMATrust and x402 modes exist nowhere else.
4. **Root-to-device delegation and device replacement hidden behind a stable OpenID Connect subject** (§18, planned), so unmodified services keep the same user when a device is lost. Farcaster, `did:plc` and KERI do succession, but every verifier in those systems must understand it; did-root-auth confines it to the provider.

The novelty is the combination and where the boundaries sit, not any cryptography. That is the right kind of novelty for a standard, but it also means anyone could assemble the same parts. The spec's value will rest on precise, testable wire rules and conformance vectors, and on getting them published before AAuth or the FIDO group fills the same gap.
