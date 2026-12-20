# did-root-auth — MVP implementation plan

Date: 2026-11-11. Updated 2026-11-18 for signup admission (D15), on 2026-11-21 when the client core and its packaging moved to did-chat (D16), on 2026-11-22 when the Matrix integration moved to did-chat (D17), and the same day for the OAuth 2.0 and OpenID Connect face (D18). Updated 2026-11-23 when the protocol moved to Sign-In with Key (D20), and 2026-11-24 when SIWK was revised after review and the spec absorbed it (D21–D24), including the early OIDC proof in P2B. The same-day follow-up adopts permanent signup-DID account IDs, private hexadecimal subjects, and response-mode-aware callbacks (D26, D27).
Status: P0 locally validated. See the completion record for subsequent work.

## Additional signup and broker qualification

B1 applies to the selected direct profile. B2 broker qualification is deferred until a relying party selects it. Existing MVP phase evidence applies to direct sign-in. SIWK defines the external behavior and the [MVP spec](spec.md) defines this implementation profile.

| ID | Acceptance |
| --- | --- |
| B1-01 | Verify discovery and signup without agent-carried evidence. Empty metadata with an external evaluator still denies an unknown key. Reject mixed modes, unsolicited evidence and production open admission. Run existing issuer/approval tests. |
| B1-02 | Verify the exact AuthZEN request and RFC 9421 signature including target, digest, tag, key, time window and HTTPS destination. Exercise valid decisions, authenticated caller with wrong resource, bad signature, timeout, redirect, malformed/ambiguous boolean, HTTP errors and unavailable service. Only true creates a record. Confirm denial/outage mapping and redaction. |
| B1-03 | Concurrent signup, lost response, rollback/restart, active replacement and removed original key: verify atomic provenance, one account and stable subject. Upgrade the 005 schema with an issuer-admitted account and verify its stored subject and admission record after restart. Recorded operations resume even if the evaluator is down. Unregistered DIDs cannot consume admission or reserve an ID. OMATrust remains deferred. |
| B1-04 | Hold the four shared evaluation slots open. Verify no database session or DID lock is held by a waiting evaluation, a second request for the same DID gets 409, other new requests get temporary unavailability, and existing account sign-in and resumption succeed. Hold the DID lock as a decision returns. Verify completion when the lock clears, immediate ticket reuse after the lock timeout, and protection of a replacement ticket from the stale owner. Release, retry, cancel and recover an expired slot. Check a raced enrollment/reservation and that stale decisions cannot create accounts. |
| B1-05 | Rehearse issuer-preserving infrastructure moves and secret rotation with existing stored subjects, removed keys and the same sector. A changed issuer/sector needs an explicit migration. Check JWKS overlap, independent offline subject-secret recovery, refusal for a wrong issuer, truncated or different key, and coordinated restoration of stored subjects. |
| B2-01 | With a real OIDC broker, qualify trusted metadata, broker registration, authorization-code + PKCE on each link, SIWK signature only at the final provider, return hops and one authorized service consent. Reject unexpected endpoints, broker substitution, mismatched client ID, callback, state or issuer, and challenges from another transaction. Re-run the direct route. |
| B2-02 | Surface structured signup denial, upstream outage and terminal errors across client bindings without leaking bodies. Real fresh signatures report their actual auth_time. Changing the broker's display metadata or replacing a key preserves the account subject under the same registration. |

**B1 local validation, 2026-12-04**

- `scripts/check stack --phase P3` ran the storage migrator twice. It applied migration 006 once. The released 005 schema contained an issuer-admitted account with a stored pairwise subject. The account, admission provenance and exact subject survived the upgrade and PostgreSQL restart. All four evaluation slots existed. `scripts/check stack --phase P4`, `P5`, `P6` and `P7` passed issuer signup, enrollment, operator approval and client restart checks. The Rust workspace library tests and Clippy passed.
- After `cargo build --locked -p did-login --bin did-login`, the consuming decision service ran `node scripts/test-local-postgres.mjs evaluation`. Both signing algorithms passed against real did-login replicas, TLS and PostgreSQL. Four waiting decisions held zero database sessions. Duplicate, overflow, timeout, stale response and replica failure cases reached their specified outcomes. A database error rolled back signup. Retry created one account with its admission record. After restart the enrolled replacement worked with the evaluator offline and the removed original key could not reclaim the account. The homeserver’s H1 test separately covers returning sign-in, refresh and encrypted delivery during pending evaluations.
- `scripts/check unit --phase P6A` and `scripts/check stack --phase P6A` exercised the [subject-secret check](../../operations/secrets.md#subject-secret-backup-and-restore) and stored-subject continuity. The checker refused the wrong key and issuer. Keycloak completed the real exchange, and stored subjects survived key rotation and restart in both provider configurations. The production backup on replacement infrastructure and verification with existing relying parties remain operator gates. B2 broker interoperability is deferred.

**B1-04 contention regression, 2026-12-07.** `scripts/check stack --phase P3` passed with disposable PostgreSQL. The completion waited for a competing same-DID lock and returned holding it. When that lock outlasted the five-second database timeout, the applicant could obtain a new ticket immediately. The stale completion could not clear the replacement. The schema upgrade and stored-subject restart check, `cargo test --locked --workspace --lib`, formatting and workspace Clippy passed.

## 1. Scope and stopping point

Implement the login extension in [spec.md](spec.md), through locally validated code ready for review and integration. The spec implements Sign-In with Key ([SIWK](../../../specs/sign-in-with-key.md)); where SIWK changed a detail, the tests follow SIWK and cite it as "SIWK §n". Where SIWK leaves an issue open, the tests follow the implementation choice in spec §17.1 (D23). [orchestration.md](orchestration.md) owns GitHub identities, pushes, pull requests, reviews, merges, CI activation, publishing, and deployment. This plan does not execute or authorize those operations. Its phase status is implementation status, not merge or deployment status.

Deliver source, migrations, the OpenID Provider endpoints, the integration interface, the test integration, the integration conformance tests, reproducible local environment configuration, test runners, test clients, local packaging, and evidence. Each phase ends with a change ready to commit and review as one pull request, so review under orchestration.md happens one phase at a time rather than once at the end. Stop before committing, pushing branches, opening pull requests, publishing packages or images, provisioning cloud resources, configuring DNS, or deploying to staging/production. A running disposable local test stack is part of development, not a production deployment.

No agent/Muse implementation, wake gateway, Sygnal integration, product onboarding, custom pairing protocol, message-processing queue, or MPAS control-message implementation is included. Those belong to did-chat (spec D16), as do the shared client core and its Swift and Kotlin packages, and the Matrix integration with its local Matrix environment (spec D17). Do not turn non-normative research into requirements for this slice.

## 2. Execution contract

Each phase has dependencies, entry criteria, work items, tests, exit criteria, and a status line. Writer A, the operator's computer (orchestration §4, OD3), writes the code. The other writer reviews each phase's pull request. With two writers, independent phases can be written at the same time (§3).

Dependencies mean the predecessor phase's code is written and its tests pass locally. Once orchestration is active, its merged-dependency rule applies. Do not schedule overlapping edits concurrently. In particular, changes to workspace manifests, lock files, shared fixtures, or shared stack files require serial integration even when the crate implementations are independent.

**Test IDs.** Every test has an ID (`P<phase>-<nn>`, including the inserted P2A admission, P2B OIDC proof, and P6A token phases) and cites what it proves. `AC-n` is item n of spec §16. Spec §16.1 rows are cited by area and scenario, for example "§16.1 Signup: replay". Other citations are spec sections. P8-01 checks that every AC and every §16.1 row maps to at least one passing test.

**Runs.** `CI` means a deterministic command, written and run locally now, that the CI workflow written in P0 runs once the code is pushed. Before the push, no remote check has passed. Changes to `.github/`, `conformance/`, or the spec are called out for the operator to read before approval (orchestration §6.2).

**Current implementation scope (operator, 2026-11-24).** Defer all OMATrust admission and binding re-check implementation. Keep the external check hook and assume this dependency succeeds solely for sequencing the remaining work. The original OMATrust criteria below are retained for a future scope. P2A-03 through P2A-06, P4-26/27, P6A-23, P8-07 and OMATrust portions of mixed cases have no acceptance result from this implementation. Trusted-issuer admission and the remaining account eligibility checks still apply.

**Network tests.** The operator deferred the real OMAChain network tests on 2026-11-24. Assume success for local implementation sequencing. An external runner can attach at `scripts/check network --phase P2A` or `--phase P8`; both gates remain unexecuted until that runner produces evidence. Full network acceptance requires the configured RPC endpoint and authorized test attestations. Public-network attestation creation, revocation and funding are external setup.

**Evidence.** After the push, the commit and its CI run are the record. Before it, the status line (§16) gives the test command and its result. Findings that feed open decisions, such as P2A's OMATrust results, are written up in the repository. Never record tokens, enrollment codes, private keys, or full signed requests. Mark unavailable checks as blocked, not passed.

Status vocabulary: `not_started`, `in_progress`, `blocked`, `code_complete`. A phase is `code_complete` only when its exit criteria pass; this never means deployed or production-ready.

## 3. Phase dependencies and deployment boundaries

| Phase | Work | Depends on | Parallelism |
|---|---|---|---|
| P0 | Workspace, test runners, and CI workflow | None | First; shared files |
| P1 | Integration interface, test integration, and conformance tests | P0 | Alongside P2. Must pass before P3 |
| P2 | Signature profile (`did-sig`) | P0 | Alongside P1 |
| P2A | Admission verifiers and OMATrust contract validation | P2 | Alongside P2B and then P3; separate admission module |
| P2B | Early OIDC authorization-code proof with configured Keycloak | P2 | Alongside P2A; must pass before P3 |
| P3 | Persistence and durable operations through the integration interface | P1, P2B | Alongside P2A; separate directories |
| P4 | did-login: signup, login, admission enforcement, discovery, errors | P2A, P3 | Serial integration |
| P5 | did-login: adding and removing devices, integration operations | P4 | Serial |
| P6 | did-login: admin API, reconciliation job, approval mode | P5 | Alongside P7 |
| P6A | did-login: tokens for registered services (OAuth and OpenID Connect) | P6 | Alongside P7; separate module |
| P7 | Client sign-in library and test clients | P4; P7-18 also needs P5, and P7-19 to P7-24 need P6A | Alongside P5, P6, and P6A; separate crates |
| P8 | Integrated acceptance (the §16 gate) | P6A, P7 | Serial |
| P9 | Local packaging and handoff | P8 | Final; beyond the §16 gate |

The slice is accepted when P8 passes. P9 prepares the handoff for deployment and for did-chat, which spec §16 does not require. did-chat builds the Swift and Kotlin packages on the sign-in library (spec D16), connects Matrix as a registered service once P6A is done (spec D18), and builds the fallback Matrix integration on the integration interface once P5 is done (spec D17).

**No production service is a prerequisite.** P1 builds the test integration and the local environment. P4 adds did-login to it. P7–P8 exercise it with test clients. D15 adds an external dependency: AC-3 requires real OMATrust attestations on an OMAChain test network. Deterministic tests use local fixtures, but full acceptance additionally needs that network and authorized test fixtures. The test integration is a test double, not a service. P2B adds a pinned Keycloak as a test peer and proves configuration-only OIDC sign-in before persistence and the full fallback implementation. P6A repeats and extends that proof with the complete implementation (AC-12). Keycloak is not an integration, and P2B needs no OMATrust network access.

**Runtime boundary.** did-login is an authentication/credential service, not a proxy for the service's traffic. Clients call it for registration, login and credential management, then call the service directly with the returned token. did-login needs its own database and, only with an integration, private access to the admin APIs it uses (spec §14.4). Production issuer admission requires a trusted token-issuing service; OMATrust admission requires configured OMAChain RPC/EAS access. This plan supplies a test issuer, not a production app backend.

For the future deployment orchestrator, there are useful rollout boundaries, but no requirement to split source into independently deployed products:

| Future boundary | Artifact this plan prepares | External work, not performed here |
|---|---|---|
| A. Service foundation | None here: each integration's project prepares its service (for Matrix, did-chat's MVP plan) | That project's plan |
| B. Login extension | did-login as a library with migrations, the image build recipe, the integration conformance tests, and a smoke runner | Each integration's project builds its did-login image; applying migrations, starting it beside the service, validating signed login, and enabling the signup policy follow that project's deployment |
| C. Client distribution | None here: did-chat builds the client packages (spec D16) | did-chat's plan |

A and B can be steps of one staging rollout. Keep registration closed to public users until B passes and the D15 admission policy is configured with trusted issuers, accepted witnesses, limits and chain settings. `open` must remain restricted to development/testing. Actual deployment jobs, image mirroring, backups/restoration, rollout rollback, and production approvals remain orchestration work. The local scripts must be reusable by that system without embedding its credentials or choosing its hosts.

## 4. P0 — Workspace, test runners, and CI workflow

**Dependencies:** none. **Status:** `code_complete`.

**Entry:** current spec and orchestration.md read; working-tree edits preserved.

- [x] Establish the Rust workspace for `did-sig`, `did-login`, the sign-in library (`did-login-client`), the test integration, and test clients (spec §14.1). Do not create empty implementations for out-of-scope services.
- [x] Select and record a reproducible Rust toolchain, and check the actual upstream APIs before relying on version claims.
- [x] Add formatting, lint, unit, conformance, stack-test, and acceptance runners. Choose concrete command names and document them in the README; later phases extend the same runners. Each runner can select one phase's tests (for example `--phase P4`).
- [x] Write `.github/workflows/ci.yml` that calls the same runners. It does nothing until the code is pushed.
- [x] Add ignores for generated credentials, local databases, build artifacts, and test outputs. Define configuration via names and templates, never real credentials.
- [x] Inventory open decisions. O1 is decided by D15: implement both issuer and OMATrust admission. Use development `open` only for baseline infrastructure probes, not as a substitute for admission acceptance. O2, O5, and O7 moved to did-chat (spec D17). O4 is resolved with Apache-2.0 for the project and all workspace crates (spec §14.2). O3/O10 use the spec's configurable proposed defaults for tests. P2A investigates O11/O12 and records the operator's decisions before freezing admission behavior; test-only witness/limit settings are not production decisions. O16 leaves broader OMATrust revocation open; only URL-to-key binding revocation is settled, and its re-check cache/outage behavior needs an explicit decision. Tests use O13's recommended default subject type (`pairwise`), the implementation choice for SIWK open issue 4; O14 and O15 are later work. Every SIWK open issue follows spec §17.1 (D23, D24).

| # | Test | Runs |
|---|---|---|
| P0-01 | From a clean checkout, build, format check, and lint pass with the pinned toolchain. | CI |
| P0-02 | Each runner exists. A runner whose phase has no tests yet reports "no tests", never a pass. | CI |
| P0-03 | Configuration validation: a missing required setting fails at startup and names the setting. No signup mode is enabled unless configured (§7.2). | CI |
| P0-04 | No credentials in the tree: a secret scan passes, and generated-credential paths are ignored. | CI |
| P0-05 | The CI workflow calls only the documented runners and passes a workflow linter. | CI |

**Exit:** P0-01 to P0-05 pass; the README lists every runner command. **Evidence:** status line with the commands and toolchain version.

The Phase 0 in orchestration §12 (the ruleset and the permission checks on a throwaway repository) is separate and needs no code. It must be done before this P0's pull request is pushed, so the gate exists when review starts.

## 5. P1 — Integration interface, test integration, and conformance tests

**Dependencies:** P0. **Status:** `code_complete`. The Matrix stack and MAS feasibility gate P1 held before D17 moved to did-chat's MVP plan (I1).

**Entry:** spec §7.1 and §16 read.

- [x] Define the integration interface in `did-login` (spec §7.1), with opaque service account and device identifiers and no type of any particular service. Keep these integration identifiers distinct from did-login’s permanent signup-DID `account_id`.
- [x] Implement the test integration: an in-memory service, deliberately unlike any real one, with hooks to inject lost responses, crashes, and failures.
- [x] Write the integration conformance tests in `conformance/` (spec §16), runnable against any integration, and run them against the test integration.
- [x] Write `deploy/local` for did-login with the test integration and pinned PostgreSQL, with an optional second did-login deployment (spec §14.3).

| # | Test | Runs |
|---|---|---|
| P1-01 | One command starts the local environment from a clean checkout, twice in a row, with no manual steps. AC-1 | CI |
| P1-02 | Every image is pinned by version and digest. §14.2 | CI |
| P1-03 | The integration conformance tests pass against the test integration. §16, AC-4 | CI |
| P1-04 | Each conformance property fails against a deliberately broken test integration: a create that is not safe to repeat, a lookup that misses after a lost response, a regeneration that leaves the old token working, a revocation that leaves the device, and a lock that leaves tokens working without declaring it. §16 | CI |

**Exit:** P1-01 to P1-04 pass. **Evidence:** status line, and the command integrations use to run the conformance tests.

## 6. P2 — Signature profile

**Dependencies:** P0. Runs alongside P1. **Status:** `code_complete`.

**Entry:** MPAS source and fixture revisions identified; signer/verifier interfaces agreed.

- [x] Port MPAS signature and DID/JWK handling into `did-sig` with attribution and source revision recorded.
- [x] Implement both suites, exact covered components, did-root-auth tag selection, raw P-256 signatures, digest/body binding, audience, caller identity, and timestamp rules.
- [x] Expose side-effect-free verification output for database-backed nonce claiming immediately before mutation. Never use an in-memory nonce store for deployed enforcement.
- [x] Add did-root-auth positive and negative fixtures without weakening inherited vectors. Signature headers, bodies and credential material must be redacted from errors/logs.

| # | Test | Runs |
|---|---|---|
| P2-01 | The RFC 9421 B.2.6 known-answer test passes. AC-2 | CI |
| P2-02 | MPAS's Ed25519 fixtures produce and verify byte for byte. AC-2 | CI |
| P2-03 | MPAS's P-256 fixtures produce and verify byte for byte. AC-2 | CI |
| P2-04 | New did-root-auth fixtures for both suites, tagged `siwk-v1`, pass. AC-2 | CI |
| P2-05 | Covered components other than exactly `("@method" "@path" "content-digest")` are rejected. §6 | CI |
| P2-06 | The key is decoded from the `did:jwk` `keyid` with nothing fetched; a JWK containing private key material is rejected. §6 | CI |
| P2-07 | An unknown algorithm, a key/algorithm mismatch, and a DER-encoded P-256 signature are rejected (`algorithm_mismatch`, `signature_invalid`). §6, §7.8 | CI |
| P2-08 | Missing `created`, `expires`, or `nonce` is rejected; `expires - created` over 60 seconds is rejected; requests just inside and just outside the clock skew (default 30 seconds) behave correctly (`signature_expired`). §6 | CI |
| P2-09 | A missing, non-`sha-256`, or wrong `Content-Digest` is rejected (`digest_mismatch`). §6 | CI |
| P2-10 | An `audience` not among the configured origins, or not in the outermost body object, is rejected (`audience_mismatch`). §6 | CI |
| P2-11 | A body `did` different from `keyid` is rejected (`identity_mismatch`). §6, AC-8 | CI |
| P2-12 | Zero or two `siwk-v1` signature members are rejected; members with other tags are ignored; any label is accepted. §6 | CI |
| P2-13 | Verification has no side effects: it claims no nonce, and an invalid request leaves nothing for the caller to claim. §6 | CI |
| P2-14 | Errors and logs contain no signature headers, bodies, or key material. | CI |

**Exit:** P2-01 to P2-14 pass for both suites. **Evidence:** status line with the conformance run, and the MPAS source revision recorded with the attribution.

## 6A. P2A — Admission verifiers and OMATrust contracts

**Dependencies:** P2. Runs alongside P2B and then P3 in separate files. **Status:** `in_progress`.

**Entry:** D15 and spec §7.2 read; signature primitives available. Record the OMATrust schema/proof source revisions used. Keep admission JWS verification distinct from RFC 9421 caller proof: both are required and have different issuers and purposes.

- [x] Implement `issuer` admission with configured trusted issuer keys, pinned EdDSA/ES256 algorithms, and validation of `iss`, `aud`, `jti`, `iat`, `exp`, maximum lifetime, optional DID-bound `sub` and opaque `ref`. Never follow token-supplied key URLs.
- [x] Build a local test issuer/helper with generated test keys. Production issuance belongs to the trusted service, not did-login or this plan.
- [ ] Confirm with OMATrust sources that Key Bindings can name `did:jwk`, the authentication/shared-control purpose rules, and the Controller Witness-to-attester relationship. Record ambiguities for operator/spec resolution rather than inventing a schema.
- [ ] Implement a bounded read-only EAS reader with configured chain ID, contract address and schema identifiers; no subject-domain fetch or indexer dependency. Validate the binding, key canonicalization/JWK match, effective/expiry times, allowed subject method, witness trust and controller relationship. Implement only the settled URL-to-key binding revocation semantics; do not infer revocation of controller or witness relationships (O16). Confirm how the selected Key Binding schema represents that settled relationship before using it in a revocation fixture.
- [ ] Evaluate Rust verification for `pop-jws`, `pop-eip712`, and `tx-encoded-value`; obtain the O12 supported subset decision. Reject unsupported proof types, never treat a recognized schema as proof validity. Resolve O11 settings explicitly.
- [ ] Publish the public test-fixture manifest: network/chain ID, EAS address, schemas, attestation UIDs, accepted test witnesses, subject/key identifiers, and expected outcomes. No signing secrets or production identities.
- [ ] Resolve the URL-to-key binding re-check outage/cache policy in §7.2/O16 explicitly before implementing that branch, consistently for `/login`, `/token`, `/authorize`, and authorization-code redemption. Broader OMATrust revocation stays open and is not an implementation prerequisite. Signup outage behavior is already `upstream_unavailable` with no account created.

| # | Test | Runs |
|---|---|---|
| P2A-01 | Valid issuer JWS for both allowed algorithms, with and without `sub`, returns validated admission metadata; no account is created by verification. §7.2 | CI |
| P2A-02 | Wrong issuer/key/algorithm/audience/DID, missing claims, invalid signature, future/expired/inverted timestamps or excessive lifetime fail as `admission_invalid`. §7.8 | CI |
| P2A-03 | Valid supported Key Binding proofs and Controller Witness relation pass; wrong schema/key/purpose/controller, expired/not-yet-effective bindings, unaccepted witness or disallowed subject method fail. Revocation fixtures cover only the settled URL-to-key binding semantics; other OMATrust revocation behavior is not asserted. §7.2, O16 | CI |
| P2A-04 | Every supported O12 proof type has positive and adversarial vectors; unsupported types fail closed. §7.2, O12 | CI |
| P2A-05 | Network/contract/schema misconfiguration fails clearly; bounded RPC failures return `upstream_unavailable`; no subject URL is fetched. §7.2 | CI |
| P2A-06 | Read real OMAChain test-network attestations and validate the accepted proof/controller relationship for Ed25519 and P-256 test DIDs. Record chain and attestation identifiers. AC-3 prerequisite | Network |
| P2A-07 | An admission token whose header `typ` is not `siwk-admission+jwt` gets `admission_invalid`, as does one whose `aud` is not did-login's issuer. SIWK §3.4.2, spec §7.2 | CI |

**Exit:** P2A-01 through P2A-05 and P2A-07 pass, O11/O12 and the re-check outage behavior are recorded, and the fixture contract is confirmed. P2A-06 may remain explicitly blocked while endpoint code is written against validated fixtures; it must pass for P8 acceptance. **Evidence:** verifier report, source revisions, decision references, and separate network-probe result.

## 6B. P2B — Early OIDC authorization-code proof

**Dependencies:** P2. Runs alongside P2A. **Status:** `code_complete`.

**Entry:** P2 exit passes; spec §7.12 and AC-12 read. This phase establishes feasibility before P3 starts; it does not depend on signup, OMATrust, production persistence, or the fallback integration.

- [x] Select maintained Rust JOSE, JWK, and OpenID Connect crates and record their versions before implementing token handling.
- [x] Build the smallest did-login authorization-code path using P2's real signature verification: discovery/key set, authorization request and signed completion, code redemption with client authentication and PKCE `S256`, and UserInfo as needed by the relying party. Use explicit test fixtures for an account named by the canonical signup DID A, with enrolled keys A and B, and one registered client; keep pending requests, codes, and nonce claims in test-only memory. Fixture loading is not a production signup or enrollment API.
- [x] Add a version-and-digest-pinned Keycloak in a separate `deploy/local` test profile. Configure it to use did-login as an upstream OpenID Provider and allow unattended sign-in. No Keycloak plugin, source changes, or SIWK-specific authentication code is allowed.
- [x] Have a test client initiate the service's own sign-in, follow its redirects with a cookie jar, sign did-login's completion, and finish a usable Keycloak session. Record the exact client authentication, PKCE, claim-mapping, and first-login settings. Keep this test and reuse the OIDC implementation in P6A, replacing the fixture stores there.

| # | Test | Runs |
|---|---|---|
| P2B-01 | From clean local state, configured Keycloak initiates authorization, redeems a signed completion's code using client authentication and PKCE, validates the ID token, and establishes a usable service session without an interactive step. Keycloak is unchanged; record the version, settings, and command. D18, D21, D24, AC-12 feasibility | CI |
| P2B-02 | Ed25519 and P-256 fixture devices of one account independently complete that flow and reach the same Keycloak user, with the same `sub` and distinct enrollment `sid`s. §5, AC-12 feasibility | CI |
| P2B-03 | An invalid or replayed signed completion, an unregistered redirect URI, a wrong PKCE verifier, or a reused authorization code cannot establish a new session. §6, §7.12 | CI |

**Exit:** P2B-01 to P2B-03 pass before P3 begins. A failure requiring SIWK-specific service code or an interactive step is recorded for a design decision, not bypassed with a mock. This proves the OIDC path's feasibility only; AC-12 acceptance still requires P6A-14 against the complete implementation. **Evidence:** status line, pinned versions, reproducible settings, test commands, and identified fixture-only components.

## 7. P3 — Persistence and upstream operations

**Dependencies:** P1, P2B. Runs alongside P2A. **Status:** `code_complete` for the current operator scope.

**Entry:** the integration interface, test integration, and conformance tests from P1; the OIDC feasibility gate from P2B passes. The checked items below cover the current issuer-admission scope. OMATrust binding state and subject accounting remain deferred by operator instruction.

- [x] Write migrations for enrollments, device/session references, nonce claims, enrollment authorizations, signup policy state, admission consumption (`iss`, `jti`), issuer/subject counters, account admission provenance, binding re-check state, and durable operations.
- [x] Enforce username and enrollment uniqueness; atomically bind an enrollment code to one operation. Store code verifiers rather than plaintext codes where practical.
- [x] Run every upstream step through the integration interface (spec §7.1), with bounded requests, per-DID coordination, and reconciliation of lost responses.
- [x] Make operation identity distinguish enrollment lifetimes so a removed/re-enrolled DID cannot accidentally resume an older operation. Preserve the spec's retry bindings to DID/account/code.
- [x] Consume admission and increment its quota atomically with signup reservation; bind retries to the original operation and never consume/count twice. Preserve issuer/ref or subject/attestation provenance. Resolve quota accounting for abandoned operations explicitly before implementing cleanup.
- [x] Implement abandoned-operation cleanup and interrupted removal recovery. No access token is stored by did-login.
- [x] Use the original signup key’s canonical DID as the permanent `account_id` (SIWK §3.1, spec D26). Atomically reserve it at signup and retain the reservation after key removal or account retirement. Compare underlying key material to prevent JWK aliases. Allocate opaque enrollment identifiers separately and never reuse them; derive service-specific `sid`s as §5 specifies.
- [x] Without an integration, complete signup, enrollment, and removal in the transaction that records them, still finding retries by their operation record (spec §7.11).

| # | Test | Runs |
|---|---|---|
| P3-01 | Migrations apply to an empty database; running them again changes nothing; a restart keeps existing data. | CI |
| P3-02 | Of two concurrent claims of one nonce, exactly one succeeds, and the nonce stays claimed until `expires` plus the configured clock skew, and is pruned only after that. §6, D21 | CI |
| P3-03 | Of two concurrent signup reservations of one username, exactly one succeeds. §7.11 | CI |
| P3-04 | A dID has at most one active or in-progress enrollment; a device ID belongs to one enrollment; an enrollment code is consumed once. §7.11 | CI |
| P3-05 | While one request advances a dID's operation, a second for the same dID gets `operation_in_progress`. §7.11 | CI |
| P3-06 | With a crash injected after each upstream step succeeds and before it is recorded, resuming yields one account, one session, and one device. §7.11 | CI |
| P3-07 | An account or session found by username or device is adopted only if no other enrollment references it. §7.11 | CI |
| P3-08 | No access token is ever stored: the schema has no column for one, and a resumed operation whose token was lost regenerates it. §7.11 | CI |
| P3-09 | Enrollment operations are found by dID, account, and code; a removed and re-enrolled dID cannot resume an older operation. §7.11 | CI |
| P3-10 | Reconciliation completes a removal that has stalled. A signup or enrollment idle past its expiry is abandoned: its session is revoked and any account it created is locked. §7.11, §16.1 Signup: never retried | CI |
| P3-11 | Upstream calls have bounded timeouts. Upstream unavailability surfaces as `upstream_unavailable`, and a retry resumes the same operation. §7.8 | CI |
| P3-12 | Concurrent claims of one issuer/jti or the last issuer/subject quota slot admit at most one new operation; same-operation retries do not consume/count again. D15, §16.1 admission races | CI |
| P3-13 | Admission provenance and binding re-check state survive crashes; abandoned-operation accounting matches the recorded policy. §7.2, §7.11 | CI |
| P3-14 | The core reaches the service only through the integration interface and uses no type of any particular service; every P3 test runs against the test integration. §7.1, AC-4 | CI |
| P3-15 | Account IDs equal the canonical original signup DID for both suites. Equivalent JWK encodings cannot create another account. Adding key B, removing original key A, and retiring the account never change or release account ID A. Enrollment IDs and `sid`s remain opaque and are never reused. §5, D26 | CI |
| P3-16 | With no integration configured, signup, enrollment, and removal each commit in one transaction: a crash before the commit leaves nothing, and a retry after it returns the same result. §7.11 | CI |

**Exit:** P3-01 to P3-16 pass against real local PostgreSQL, with the test integration and, for P3-16, without it. Fault injection supplements real integration and never replaces it. **Evidence:** status line, plus a table of each operation state and the crash test that covers it.

## 8. P4 — did-login: signup, login, discovery, errors

**Dependencies:** P2A, P3. **Status:** `code_complete` for the current operator scope.

**Entry:** P2A deterministic gate and P3 exits pass; any outstanding network gate remains visible.

- [ ] Implement `register` and `login` under the specified paths (spec §7.2, §7.3), enforcing active account and enrollment checks, with and without an integration configured (spec §7.1, D18).
- [ ] Enforce `admission.type` dispatch for issuer and OMATrust admissions using P2A, P3 consumption/counters, and the §7.2 retry-before-admission ordering. Keep `open` development-only. Leave `web-bot-auth`, `x402`, and app attestation unimplemented; refuse unsupported modes at startup.
- [ ] Implement one shared status check for enrollments admitted by URL-to-key bindings, with a shared due time/cache across flows (proposed default interval 24 hours). Invoke it at `/login` now and expose it for `/token`, `/authorize`, and code redemption in P6A. Revoked/expired bindings remove only the affected enrollment through the existing removal mechanism. Test with an injectable clock and P2A's explicitly resolved outage/cache policy; broader OMATrust revocation remains open (O16). Admission tokens are not required for routine renewal.
- [ ] Implement the `base_url` and audience configuration and the integration's discovery hook (spec §7.10), error envelope, request/body limits, health/readiness and sanitized operational diagnostics.
- [ ] Add did-login with the test integration to local Compose, and write the image build recipe each integration's project reuses. Keep the integration's credential in did-login's configuration only.

| # | Test | Runs |
|---|---|---|
| P4-01 | An Ed25519 dID signs up on its own and gets its canonical signup DID as `account_id`, `account_status` `active`, and, from the test integration, `user_id`, `device_id`, and a working token. AC-3, D26 | CI |
| P4-02 | The same with a P-256 dID. AC-3 | CI |
| P4-03 | Each suite logs in and gets a working token for the same device. AC-3, §7.3 | CI |
| P4-04 | A captured signup request sent again gets `replay`, and nothing is created twice. §16.1 Signup: replay | CI |
| P4-05 | A signup signed for another did-login deployment gets `audience_mismatch`. §16.1 Signup: audience | CI |
| P4-06 | Two dIDs asking for one username at once: one account is created, the other gets `username_taken`. §16.1 Signup: same username | CI |
| P4-07 | One dID sending two signups at once: one proceeds, the other gets `operation_in_progress`, and its retry returns the account. §16.1 Signup: same dID | CI |
| P4-08 | An enrolled dID signing up with another username gets `key_already_enrolled`; with its own username it gets its sign-in result, and nothing is created. §16.1 Signup: enrolled dID, §7.2 | CI |
| P4-09 | A retry naming another username while the signup is in progress gets `operation_conflict`. §7.2 | CI |
| P4-10 | did-login crashes after the integration created the account and before recording it; the client's retry resumes, leaving one account. §16.1 Signup: crash | CI |
| P4-11 | The response creating the session is lost; the retry finds the session by device and regenerates its token, leaving one session and one device. §16.1 Signup: lost response | CI |
| P4-12 | With no signup mode admitting the request, signup gets `signup_closed` and creates nothing. AC-8 | CI |
| P4-13 | A dID logging in to an account it isn't enrolled for gets `key_not_enrolled`. §16.1 Login: wrong account | CI |
| P4-14 | Two logins for one dID at once both return tokens for the same device; only the later one works; the device and its keys are unchanged. §16.1 Login: concurrent | CI |
| P4-15 | After a lost login response, the next login returns a working token for the same device. §16.1 Login: lost response | CI |
| P4-16 | Locked, pending, and deactivated accounts get `account_locked`, `account_pending`, and `account_deactivated`, with no token. AC-8 | CI |
| P4-17 | Through the endpoints, invalid, expired, and replayed signatures, a wrong audience, a mismatched body `did`, and an unenrolled key are each rejected with their §7.8 code. AC-8 | CI |
| P4-18 | Errors use the §7.8 envelope and codes; an oversized body gets `invalid_request`. §7.8 | CI |
| P4-19 | did-login passes its configured `base_url` to the integration's discovery hook, and accepts only that URL's origin as `audience`. §7.10 | CI |
| P4-20 | Behind a proxy that rewrites `Host`, signatures still verify. §6 | CI |
| P4-21 | The integration's credential is in did-login's configuration only, and appears in no other container, log, or error. §7.1, §14.4 | CI |
| P4-22 | `open` mode is active only when configured; configuring `x402` or `web-bot-auth` fails at startup with a clear error. §7.2 | CI |
| P4-23 | Both DID suites register through each MVP admission mode; metadata is recorded and all successful tokens work with the test integration. AC-3 (deterministic fixtures) | CI |
| P4-24 | Reusing a single-use token for a second DID fails; a lost-response retry by the original DID returns the same account without a new admission or second quota use. §16.1 admission token rows | CI |
| P4-25 | Every §7.8 admission failure and issuer/subject quota exhaustion rejects without provisioning. Exhaustion returns `admission_limit_reached`. AC-8 | CI |
| P4-26 | OMAChain outage during signup creates nothing and returns `upstream_unavailable`. §16.1 Signup: chain outage | CI |
| P4-27 | URL-to-key binding revocation/expiry at the next due `/login` check removes the affected enrollment and rejects login; calls inside the interval and outage cases follow recorded policy. Broader OMATrust revocation is not inferred. P6A-23 covers the OIDC paths using the same check. §16.1 Sign-in: revoked binding, O16 | CI |
| P4-28 | With no integration configured, a dID signs up through each MVP admission and gets `account_id` and `account_status`, and no `sid`, and nothing is created outside did-login. Signup without `username` succeeds, and two accounts may suggest the same `username`. §7.2, D18, SIWK §3.4 | CI |
| P4-29 | With no integration configured, `POST /did-root-auth/v1/login` gets `invalid_request`. §7.3 | CI |
| P4-30 | A signed request without `version` or `type`, or whose `type` is not the one its endpoint takes, gets `invalid_request`, and nothing changes. Every error body has `error` and may have `error_description`, and none has `message`. SIWK §3.2.2, §3.11, spec §7.4, §7.5, §7.8 | CI |
| P4-31 | Through the endpoints, a request replayed after its `expires` but within the configured clock skew gets `replay`, and nothing changes. §6, §16.1 Signatures: replay within skew, D21 | CI |
| P4-32 | After removal of original key A, a fresh signup signed by A, including an equivalent JWK encoding, fails with `account_id_reserved`. No admission is consumed, account created, or enrollment restored. Repeat after account retirement and abandonment of a reserved signup. Existing active enrollments and resumable operations still use the ordinary retry rules. §5, §7.2, §16.1 Signup: removed original key, D26 Exercise a completed signup retry when the account has since been locked or an applicable binding recheck is due. No usable credential is returned for a disabled account or removed enrollment. | CI |

**Exit:** P4-01 to P4-32 pass through the stack-test runner against the local environment. No test registers through an invitation. **Evidence:** status line.

## 9. P5 — did-login: adding and removing devices, integration operations

**Dependencies:** P4. **Status:** `code_complete` for the current operator scope. The Matrix cross-signing reset tests moved to did-chat's MVP plan (I2-06, I2-07).

**Entry:** P4 exit passes.

- [ ] Implement `keys/authorize`, `keys/enroll`, and `keys/remove` under the specified paths, and the routing and checks for integration operations (spec §7.4–§7.6).
- [ ] Handle enrollment retries before unused-code/new-DID checks, as corrected in §7.4. Every retry still verifies a fresh signature and nonce; completed-but-removed or abandoned operations stay rejected.
- [ ] Generate enrollment codes with at least 128 random bits, and store a verifier rather than the code.

| # | Test | Runs |
|---|---|---|
| P5-01 | An enrolled device authorizes, the new device enrolls with its own key, and the new device's token works. AC-5 | CI |
| P5-02 | An authorization alone enrolls nothing, and an enrollment without a valid authorization fails. AC-5 | CI |
| P5-03 | An enrollment for a new dID signed by a different key gets `identity_mismatch`, and nothing is created. §16.1 Enrollment: other key | CI |
| P5-04 | A code that is expired, used, issued for another account, or bound to another dID gets `enrollment_code_invalid`. AC-8 | CI |
| P5-05 | A device authorizes `new_did`, which then signs up on its own; the signup succeeds and the code fails with `key_already_enrolled`. §16.1 Enrollment: signup first | CI |
| P5-06 | The new device crashes after enrollment completed; its retry with the same code returns the same device and a working token. §16.1 Enrollment: crash | CI |
| P5-07 | After a device's enrollment is removed, its retry of the earlier enrollment request gets `enrollment_code_invalid`, and the enrollment stays removed. §16.1 Enrollment: removed | CI |
| P5-08 | An enrollment while an operation for this dID is in progress with another account or code gets `operation_conflict`. §7.4 | CI |
| P5-09 | Codes carry at least 128 random bits, and the database holds no code in plain text. §7.4 | CI |
| P5-10 | Removal revokes the session and removes the device through the integration, and the removed dID can no longer sign in. AC-7 | CI |
| P5-11 | A removal interrupted after the session was revoked makes sign-in fail at once, and reconciliation removes the device. §16.1 Removal: interrupted | CI |
| P5-12 | Any enrolled dID of the account can remove a device, including the one being removed; a dID not enrolled gets `key_not_enrolled`. §7.5 | CI |
| P5-13 | A login racing a removal fails once the removal has started; no token is issued after that. §7.11 | CI |
| P5-14 | An integration operation signed by an enrolled dID reaches the test integration with its account and dID, after the signature, enrollment, account-state, and nonce checks; a replay gets `replay`. §7.6 | CI |
| P5-15 | An integration operation from a dID not enrolled gets `key_not_enrolled`, and the integration is not called. An operation path that collides with did-login's own fails at startup. §7.6 | CI |
| P5-16 | Key A creates account A, authorizes B, and B enrolls with its own signature. B signs with `did=B, account_id=A`; after A is removed only B can act. The account ID stays A. A can return only through fresh authorized enrollment or recovery; a signature matching the account ID alone grants nothing. No root-delegation implementation is required. §5, §7.4–§7.7, D26 Repeat a completed enrollment request after a lock or an applicable binding recheck becomes due. Enforce the same checks as credential renewal before returning a usable session. | CI |

**Exit:** P5-01 to P5-16 pass through the stack-test runner. **Evidence:** status line.

## 10. P6 — did-login: admin API, reconciliation job, approval mode

**Dependencies:** P5. Runs alongside P7. **Status:** `code_complete` within the operator-approved scope.

**Entry:** P5 exit passes.

- [ ] Implement the separately authenticated admin API on its own listener (spec §7.9): unlock pending accounts, issue a recovery enrollment code (§7.7), remove a dID, lock or deactivate an account, inspect an account, and list and reconcile incomplete operations. Add configuration of trusted admission issuers, accepted witnesses and signup limits, subject block/unblock, and lookup/locking of all accounts admitted by an issuer reference or subject (§7.9).
- [ ] Run reconciliation (built in P3) as a scheduled job with the configured thresholds.
- [ ] Implement `approval` mode for integrations whose lock rejects existing tokens (spec §7.2, §16). With an integration that declares otherwise, refuse the mode at startup and say why. Without an integration, the mode needs nothing from a service, because a pending account gets no token (spec §7.2).

| # | Test | Runs |
|---|---|---|
| P6-01 | Admin calls require the admin credential: a user signature or no credential is refused, and nothing changes. §7.9 | CI |
| P6-02 | An admin-issued recovery code is redeemed by a new device signing with its own key; no admin call enrolls a key without that signature. §7.7 | CI |
| P6-03 | Admin removal, locking, and deactivation have the same effects as the user flows (P5-10, P4-16). §7.9 | CI |
| P6-04 | Inspecting an account lists its enrolled dIDs and admission provenance (issuer/ref or subject/attestation UIDs), without returning raw admission tokens. §7.9 | CI |
| P6-05 | Listing incomplete operations shows a stalled one, and triggering reconciliation completes or abandons it. §7.9, §7.11 | CI |
| P6-06 | The scheduled job reconciles at the configured thresholds (O10 defaults, shortened in tests). §7.11 | CI |
| P6-07 | With the test integration, approval-mode signup creates a pending account (`account_pending`), the admin unlocks it, and login then works. With an integration that declares its lock does not reject tokens, configuring the mode fails at startup. Without an integration, a pending account's token requests get `account_pending` until it is unlocked. §7.2, §16 | CI |
| P6-11 | Approval-mode signup returns `account_status` `pending` and an `approval_code`; the admin API shows the same code for that account, and a retry of the signup returns the same code. SIWK §3.4.3, spec §7.2 | CI |
| P6-08 | Only an authenticated admin can manage issuers/witnesses/limits and subject blocks; subsequent admission obeys the updated policy. §7.9 | CI |
| P6-09 | Lookup and bulk lock by issuer reference or subject affect exactly the matching accounts; locked accounts cannot obtain usable sessions. §7.9 | CI |
| P6-10 | The admin API answers only on its own listener: admin routes requested on the client listener get 404 and change nothing. §7.9, §14.4 | CI |

**Exit:** P6-01 to P6-11 pass through the stack-test runner. **Evidence:** status line.

## 10A. P6A — did-login: tokens for registered services

**Dependencies:** P6. Runs alongside P7 in its own module. **Status:** `code_complete` for the current scope. The OMATrust-specific checks remain deferred.

**Entry:** P6 exit passes; P2B's OIDC proof and recorded settings are available; spec D18, §4.1, and §7.12 read.

- [x] Reuse P2B's OIDC code and crate choices, checking upstream APIs before extending them; record any version changes.
- [x] Write migrations for registered services, token-signing keys, pending authorization requests, authorization codes (stored as verifiers), and back-channel logout deliveries.
- [x] Implement the OpenID Provider endpoints (spec §7.10, §7.12): discovery, the key set, the authorization endpoint and its signed completion, the token endpoint (authorization code with PKCE `S256`; `private_key_jwt` and `client_secret_basic`), UserInfo, and the device token request.
- [x] Add admin operations on P6's listener to register, change, and remove services, and to add, retire, and rotate signing keys (spec §7.9).
- [x] Send back-channel logout tokens on removal, lock, and deactivation, with retries recorded in the database (spec §7.12).
- [x] Derive public and pairwise subjects with the dedicated secret and exact JCS/HMAC/hex format in §7.12. Store public subjects by account, pairwise subjects by account and sector, and each `sid` by enrollment and service when first issued. Retain subject mappings/tombstones through registration deletion and account retirement; collisions fail closed. Include the derivation secret and account-ID reservations in the backup contract. Reuse existing subjects for later registrations in the same sector; fix each registration's subject type and sector. Reject sector-changing updates and, for pairwise authorization-code clients, multiple or absent redirect hosts; `sector_identifier_uri` is unsupported in the MVP (spec §5, §7.12, D22, D24). Add the deployment setting, off by default, that requires a logout URI at registration (spec §17.1).
- [ ] Deferred with OMATrust: invoke P4's shared URL-to-key binding status check before direct token issuance, authorization completion, and code redemption, including without an integration. Share due times/cache across flows and enforce the resolved outage policy; do not invent broader OMATrust revocation rules (spec §7.2, O16).
- [x] Run P2B's configured Keycloak against the complete implementation, replacing fixture-only account, registration, nonce, and code stores with production paths. Retain the early proof as a regression test (spec §14.3).

| # | Test | Runs |
|---|---|---|
| P6A-01 | The discovery document validates under OpenID Connect Discovery 1.0: `issuer` is the `base_url` origin; it lists only `response_type` `code`, the `authorization_code` grant, PKCE `S256`, `RS256` and `ES256`, both subject types, and back-channel logout support. The key set has a `kid` for every key and no private parts. §7.10, §7.12, AC-11 | CI |
| P6A-02 | Services are registered, changed, and removed only through the admin API. A device token request or authorization request for an unregistered service, or one not registered for that flow, gets `client_unknown` or the matching OAuth error, and nothing is issued. §7.9, §7.12, §16.1 Tokens: unregistered service | CI |
| P6A-03 | A device token request from an enrolled device returns an RFC 8693-shaped response whose ID token an off-the-shelf OpenID Connect library verifies against the key set, with `iss`, `sub`, `aud` equal to the service's `client_id`, `iat`, `exp` within the lifetime, `jti`, `auth_time`, `amr` `["pop"]`, and `sid`. No claim holds a dID, a key, or admission data. §7.12, AC-11 | CI |
| P6A-04 | A device token request with an invalid, expired, or replayed signature, a wrong audience, an unenrolled dID, or a locked, pending, or deactivated account is rejected with its §7.8 code, and nothing is issued. §7.8, §7.12 | CI |
| P6A-05 | Both public and pairwise subjects are stored private derivations of the permanent account DID, encoded directly as 64 lowercase hexadecimal characters. No subject exposes the raw DID. Public clients share the account’s public subject; pairwise clients share a subject only within a sector. All devices of one account get the same subject in that namespace, and different accounts get different subjects. §5, §7.12, AC-11, D26 | CI |
| P6A-06 | An off-the-shelf OpenID Connect relying-party library, as a test peer, starts the authorization-code flow. The test client follows the redirect, signs the completion, and follows `redirect_to`. The library redeems the code with PKCE and `private_key_jwt` and receives a valid ID token carrying its `nonce`. No page is shown and no cookie is set. §7.12, AC-11 UserInfo accepts the opaque bearer until expiry and rejects an ID token. An off-the-shelf JWT verifier rejects the bearer as an ID token. | CI |
| P6A-07 | Authorization requests with an unknown client, a redirect URI not exactly registered, missing or `plain` PKCE, a `response_type` other than `code`, or no `openid` scope are refused as OpenID Connect Core §3.1.2.6 requires, never redirecting to an unregistered URI. §7.12 | CI |
| P6A-08 | Completing an expired or completed authorization request gets `authorization_request_invalid`. A code redeemed twice, by another service, or with another redirect URI or verifier gets `invalid_grant`, and codes expire after their lifetime. §16.1 Tokens: completed twice, code reuse | CI |
| P6A-09 | `prompt=none` gets `login_required`; `prompt=login` and `max_age` are met by the signed completion, and `auth_time` records it. §7.12 | CI |
| P6A-10 | No response in any flow contains a refresh token, and `refresh_token`, `password`, and `client_credentials` grants get `unsupported_grant_type`. D18, §16.1 Tokens: other grants, AC-11 | CI |
| P6A-11 | Removing a device sends a logout token with its `sid` to each service registered with a logout URI, and locking or deactivating an account sends one with its `sub`; each validates under OpenID Connect Back-Channel Logout 1.0. A service that is down is retried until it accepts or the retry time passes; services without a logout URI get nothing. §7.5, §7.12, §16.1 Tokens: logout endpoint down, AC-7, AC-11 | CI |
| P6A-12 | A token request or authorization completion racing a removal or lock issues nothing once the removal or lock has started. §16.1 Tokens: removal race | CI |
| P6A-13 | A new signing key is published before it signs; tokens signed by a retired key verify until they expire, after which the key leaves the key set. No private key appears in a log, error, response, or another container. §7.12, §14.4 | CI |
| P6A-14 | Repeat P2B's configured-Keycloak proof with the complete did-login implementation: flow 2 works without a browser and two devices of one account reach the same Keycloak user. No fixture-only stores or service authentication code are used. Its JWT Authorization Grant is not tested (spec AC-12, D21). Record the Keycloak version and settings. AC-12 | CI |
| P6A-15 | A deployment with no integration starts, holds no service credential, and passes P6A-01 to P6A-13; the same tests pass with the test integration also configured. D18, §7.1 | CI |
| P6A-16 | The discovery document lists every SIWK parameter, `siwk_versions_supported` is `["1"]`, each `siwk_*_endpoint` is a URL did-login serves, `siwk_admission_types_supported` lists exactly the enabled admission types, and `authorization_response_iss_parameter_supported` is `true`. SIWK §2.1, spec §7.10 | CI |
| P6A-17 | For a `pairwise` service, one enrollment's `sid` differs between two services and between ID tokens and logout tokens of different services; each service's logout token carries the `sid` its ID tokens carried. SIWK §2.4, spec §5, §7.12 | CI |
| P6A-18 | The authorization endpoint's JSON response contains `issuer`, `request_id`, `expires_in`, and `client_id`; `redirect_to` carries `iss` equal to the issuer, and an off-the-shelf relying-party library that checks `iss` accepts it. SIWK §2.5, §3.6, spec §7.12 | CI |
| P6A-19 | The registration API has no `aud` setting. Every ID token in both flows, and every logout token, carries the service's `client_id` as `aud`, and no setting changes an ID token's `aud` or claims to fit a JWT-bearer grant or token exchange. SIWK §2.3, §2.6, spec §7.12, §17.1 issue 6, D21 | CI |
| P6A-20 | Changing a registration's subject type or pairwise sector is rejected, including redirect-host or enabled-flow changes that would alter that sector; registration and issued subjects stay unchanged. Same-host redirect updates succeed. Pairwise authorization-code registrations with multiple or absent redirect hosts, and requests to use unsupported `sector_identifier_uri`, are rejected. A service registered only for flow 1 uses its `client_id` as its sector. Changing the pairwise derivation secret leaves stored subjects unchanged; a later client registered in an existing sector receives the stored account subject. SIWK §2.4, spec §5, §7.12, §16.1 Subjects, §17.1 issue 4, D22, D24 | CI |
| P6A-21 | A code issued before its device's removal, or before its account was locked, and redeemed after gets `invalid_grant`, and no token is issued. SIWK §2.8, spec §7.5, §7.12, §16.1 Tokens: code after removal, D21 | CI |
| P6A-22 | With the deployment setting that requires a logout URI on, registering or changing a service without one is refused; with it off, the default, such a registration succeeds. Spec §7.12, §17.1 issue 11 | CI |
| P6A-23 | Without an integration, a revoked/expired URL-to-key binding discovered at a due check prevents issuance through `/token` and `/authorize` (`key_not_enrolled`) and code redemption (`invalid_grant`), and removes only the affected enrollment. Include a code issued before the binding was revoked, switching flows before/after the shared due time, and the resolved outage/cache cases. Repeat with an integration configured; checks agree with P4-27. No wider OMATrust revocation behavior is assumed. §7.2, §7.12, §16.1 Sign-in: revoked binding, O16 | CI |
| P6A-24 | Known-answer vectors cover the JCS/HMAC inputs and lowercase-hex output for public and pairwise subjects. B replacing A leaves account A and all subjects unchanged. Restart, derivation-secret rotation, and deletion/re-registration of a client in the same sector preserve stored subjects. An injected derivation collision fails closed without linking accounts. §7.12, §16.1 Subjects: replacement, D26 | CI |

**Exit:** P6A-01 to P6A-24 pass through the stack-test runner. **Evidence:** status line, the chosen crates, and the Keycloak settings used in P6A-14.

## 11. P7 — Client sign-in library and test clients

**Dependencies:** P4; P7-18 also needs P5, and P7-19 to P7-24 need P6A. Runs alongside P5, P6, and P6A. **Status:** `code_complete` within the current scope. The Matrix SDK, encryption, and verification tests P7 held before D17 moved to did-chat: its MVP plan's P1 and I3.

**Entry:** actual did-login API available locally.

- [ ] Implement typed authentication operations against a given `base_url` in the sign-in library (`did-login-client`), independent of any service, with a platform signer callback and separate software signers for tests. Accept typed issuer-token or OMATrust admission input at signup; preserve the same operation across retry without asking for another token. Never publish a human device key on-chain automatically.
- [ ] In the library, persist account/device identity and coordinate renewal across processes as §9 requires.
- [ ] In the library, get tokens for registered services: the device token request, and an authorization request completed by following the service's redirect itself (spec §9, §7.12).
- [ ] Write two small test clients that exercise registration, device enrollment, integration operations, and renewal against the test integration. These are test support, not a product client.

| # | Test | Runs |
|---|---|---|
| P7-01 | The sign-in library derives the dID from the signer's public JWK and builds the signature base itself. A P-256 signer returning DER is converted to `R || S`. The signer is never asked for its private key. §9.1, AC-3 | CI |
| P7-02 | The library signs for the `base_url` the client gives it, with that URL's origin as `audience`, and refuses to replace an account's `base_url` from a link or a remote server's discovery. §7.10 | CI |
| P7-03 | A test client signs up and logs in through the library, and its token works with the test integration. §7.3 | CI |
| P7-04 | Moved to did-chat's MVP plan (P1-04): how a running Matrix SDK client takes a renewed token. | — |
| P7-05 | Shortly before expiry, or when the test integration rejects the token, the library renews by signing a new login. §7.3 | CI |
| P7-06 | Of several processes sharing a store, only one renews; the others use the token it stores, and none loops renewing. §9.3, AC-9 | CI |
| P7-07 | A late renewal response never overwrites a newer token. §9.3 | CI |
| P7-08 | If the renewing process crashes mid-renewal, another process recovers a working token. §9.3 | CI |
| P7-09 | Moved to did-chat's MVP plan (P1-03): the crypto-store lock between processes. | — |
| P7-10 | Moved to did-chat's MVP plan (P1-13): encrypted messages between two clients. | — |
| P7-11 | Moved to did-chat's MVP plan (P1-09): standard verification by QR code and emoji comparison. | — |
| P7-12 | Moved to did-chat's MVP plan (P1-05): room keys only for cross-signed devices. | — |
| P7-13 | Moved to did-chat's MVP plan (P1-14): an enrolled device is cross-signed and then receives room keys. | — |
| P7-14 | Moved to did-chat's MVP plan (I3-01): renewal keeps the Matrix device and identity keys. | — |
| P7-15 | Moved to did-chat's MVP plan (P1-06): `VerifiedUserChangedIdentity`. | — |
| P7-16 | Moved to did-chat's MVP plan (P1-08): no server-side key backup, and encrypted rooms. | — |
| P7-17 | Test clients sign up through both MVP admissions and both DID suites, retry with the same admission after a lost response, and renew without an admission token. AC-3 | CI |
| P7-18 | A test client adds a device through enrollment (P5) and calls an integration operation (P5-14), and both devices' tokens work with the test integration. AC-9, §7.4, §7.6 | CI |
| P7-19 | The library gets a device token for a registered service and returns it unchanged; tokens for one service never revoke another service's or an earlier one. §7.12, §9.3 | CI |
| P7-20 | Given the authorization URL a service redirected to, the library follows it, signs the completion only when it is on the trusted `base_url`, and returns `redirect_to`. It has no call that signs a bare `request_id`, and it refuses an authorization URL on another host. §9, §7.12 | CI |
| P7-21 | Two processes sharing one store request tokens for the same service at once; both tokens work, and no renewal lease is taken. §9.3, §7.12 | CI |
| P7-22 | The library finds did-login's signed endpoints in its discovery document, not from fixed paths. It refuses to sign an authorization completion whose JSON response names an `issuer` other than the trusted provider, or a `client_id` other than the service the client set out to sign in to. SIWK §3.3, §3.6.1, spec §9 | CI |
| P7-23 | During one sign-in, the library keeps and returns the cookies a test service sets across its redirects, follows redirects only to `https` URLs and only up to its limit, stops at the client's own callback (P7-24), and reports a service that answers with a page instead of a redirect as needing a browser. SIWK §3.6.1 | CI |
| P7-24 | The library reads query-mode callbacks for native loopback/private-use URIs and fragment-mode callbacks for HTTPS, without requesting the callback. Match the registered scheme, host, port and path exactly; query mode preserves registered query parameters, while fragment mode requires everything before the fragment to match exactly. Reject wrong state, unexpected response modes, duplicate/ambiguous parameters, and non-callback HTTP redirects, including changed ports or paths. Include callbacks with existing query parameters. SIWK §3.6.1.1, spec §9, D27 | CI |
| P7-25 | The opt-in post-proof continuation preserves the original cookie jar and first redirect. An unsolicited pre-proof page requires a browser. A submission is single-use, remains on the service origin and rejects provider reentry, insecure navigation and unexpected fragments. Native callbacks are consumed locally. | CI |
| P7-26 | Check the sign-in failure kind and optional status, Retry-After and code for HTML, empty, oversized, malformed and JSON replies. Check HTTP 500–599 against the OAuth `server_error` category, including the signed-signup exception for 503 `upstream_unavailable`. Exercise the same 503 at discovery, authorization and other signed requests. Distinguish a wrong URL, provider rejection, each signer callback outcome and an OS randomness failure. Check that only a provider can supply an admission answer and that diagnostics omit response bodies. §9 | CI, client unit tests |

**Exit:** P7-01 to P7-03, P7-05 to P7-08, P7-17, P7-18, and P7-19 to P7-26 pass, and the signer interface supports P-256 without exporting a platform key. Real Secure Enclave and background execution are an iOS integration gate, not claimed by software-signer tests. **Evidence:** status line.

## 12. P8 — Integrated acceptance (the §16 gate)

**Dependencies:** P6A, P7. **Status:** `not_started`.

**Entry:** all implementation phases pass their local checks.

- [ ] Run the complete spec §16 and §16.1 matrix from clean local state through one documented command.
- [ ] Test crash points on both sides of upstream success and local persistence, replay during retries, competing enrollment-code redemption, and login racing with removal.
- [ ] Verify both suites remain enabled and no test relies on an invitation to register.
- [ ] Configure shorter durations for deterministic tests without changing production defaults. Real token expiry and revocation timing is measured per integration (for Matrix, did-chat's I3-02).
- [ ] Provide an optional second did-login deployment in the local environment to check audience separation. Do not make remote DNS a local prerequisite.

| # | Test | Runs |
|---|---|---|
| P8-01 | One command, from a clean state, runs every deterministic test from P1 through P7, including P2A and P2B, and prints a matrix mapping AC-1 to AC-12 and every §16.1 row to test IDs/results, including the separate P8-07 network result. Missing network evidence means AC-3 and full acceptance are pending, never passed. AC-10 | CI |
| P8-02 | Crashes on both sides of each upstream success and local write, with real clients retrying, leave no duplicate user, session, or device, and never revive a removed enrollment. §7.11 | CI |
| P8-03 | Races run with real processes: competing redemptions of one code, login against removal, concurrent renewals. §7.11, §9.3 | CI |
| P8-04 | Tests shorten durations through configuration without changing the defaults (O3, O10), and expiry and revocation take effect on the test integration as configured. Real timing is measured in did-chat (I3-02). §7.3 | CI |
| P8-05 | Both suites stay enabled and no configuration can disable either; no test registers through an invitation. §5, D12 | CI |
| P8-06 | With the optional second did-login deployment, a signature for one is rejected at the other. Reported separately. §5, §6 | CI |
| P8-07 | With local did-login and real OMAChain test-network fixtures, independently register Ed25519 and P-256 DIDs through OMATrust and through the test issuer. With the test integration, use their sessions; without an integration, use the OIDC flows. Include due URL-to-key binding re-checks against authorized revoked/expired fixtures through `/login`, `/token`, `/authorize`, and code redemption. Broader OMATrust revocation is outside this test. P2A-06 must pass. AC-3, AC-8, O16 | Network |

**Exit:** P8-01 to P8-05 and P8-07 pass; P8-06's result is reported on its own. Any spec/API mismatch is reported for a decision, not hidden by weakening tests. **The slice is accepted here.** **Evidence:** the P8-01 matrix and sanitized test reports.

## 13. P9 — Local packaging and handoff

**Dependencies:** P8. **Status:** `not_started`.

**Entry:** locally accepted login extension and sign-in library.

- [ ] Document native signer ownership, async/error handling, storage isolation, token renewal and discovery contracts for did-chat's client core and other client implementers.
- [ ] Document how a service registers with did-login and accepts its tokens (flows, claims, subject types and why they never change, logout and what it does not guarantee, and the interactive steps unattended sign-in rules out), with the Keycloak settings from P6A-14 as the worked example, for service operators, did-chat first.
- [ ] Document the integration interface and how to run the integration conformance tests, for authors of fallback integrations.
- [ ] Provide a build/package manifest, migrations, configuration/secret-name inventory, readiness/smoke commands and ordered local startup steps for the deployment orchestrator.
- [ ] List remaining external gates: production admission issuers/witnesses/limits and chain configuration, CI identity/permissions, registry mirroring, real TLS/delegation, backup restore and app/device validation. Do not apply the iOS handoff or implement app behavior here.
- [ ] Update phase status/evidence and hand off the source tree. Stop before any git push, publication or remote deployment.

| # | Test | Runs |
|---|---|---|
| P9-01 | Moved to did-chat's plan (P2-01): Swift and Kotlin bindings. | — |
| P9-02 | P8-01 still passes after packaging. | CI |
| P9-03 | The artifacts contain no credentials, invented release URLs or checksums, or undeclared runtime dependencies. | CI |

**Exit:** P9-02 and P9-03 pass. **Evidence:** status line, local checksums, and the implementation handoff.

## 14. Risks

| Risk | Effect | Mitigation |
|---|---|---|
| The integration interface fits only Matrix | The next integration needs a breaking change | The test integration is deliberately unlike Matrix, and the conformance tests state properties, not Matrix behavior (P1) |
| The Matrix integration needs something the interface lacks | did-chat's integration (its I2) is blocked | did-chat runs its MAS feasibility gate (its I1) first; interface changes are made here, with the conformance tests |
| OMATrust schema/proof support or witness relation differs from assumptions | Admission cannot be safely implemented | P2A confirms contracts and resolves O11/O12 before freezing behavior |
| OMAChain test fixtures or RPC are unavailable | Local code can progress but full AC-3 acceptance cannot pass | Separate deterministic fixtures from mandatory P8-07 network evidence; authorized fixture owner supplies attestations |
| A service's own authorization server shows pages, such as consent or registration | Headless clients cannot sign in to it through flow 2 | P2B checks Keycloak before P3; other services are checked in their own plans (for Matrix, did-chat's I1). Unattended sign-in is the service's choice (spec §8). Flow 1, where the service accepts ID tokens directly, and the integration fallback remain |
| Services read the standards differently (audience, algorithms, claims) | A service needs settings beyond the defaults | P2B proves a widely used service by configuration only early; P6A-14 repeats the proof with the complete implementation. Registration sets algorithm and subject type per service. `aud` is always the `client_id` (D21), so a service that needs another audience waits on SIWK open issue 6 |
| did-login's token-signing keys leak | Anyone could sign in as any account at every service that trusts the deployment | Keys stay inside did-login (P6A-13), rotate through the key set, and sign short-lived tokens; an HSM later |

did-chat’s MVP plan records the risks of MAS personal sessions, introspection caching, MAS upgrades and locks (D17), and of a running SDK client missing a new token.

## 15. Cross-repository work

Each item belongs to that repository's own spec and plan (spec §15).

- **`mpas`:** P2 ports its RFC 9421 code and fixtures. Record the source revision; this repository changes nothing there.
- **`did-chat`:** connects Matrix as a registered service through MAS's upstream login once P6A is done, builds the fallback Matrix integration on the integration interface once P5 is done and runs the conformance tests against it, and builds the shared client core and its Swift and Kotlin packages on the sign-in library once P7 is done. It carries the iOS handoff (spec D16, D17).
- **`omatrust-docs` / OMATrust fixture owner:** confirm Key Binding and Controller Witness semantics; supply authorized OMAChain test-network attestations and public contract/schema identifiers. No deployment or chain writes are performed by this plan.
- **Trusted issuer service:** supply the production admission issuance integration separately. Local test issuance is included here, not the production app backend.
- **Orchestration:** handoff includes the local Keycloak proof and the separate network-enabled acceptance path and authorized fixtures described in orchestration §3 and §10. Missing network evidence keeps full acceptance pending.

## 16. Completion record

| Phase | Status | Evidence |
|---|---|---|
| P0 | code_complete | 2026-11-24, macOS arm64, Rust 1.100.0. `scripts/check ci --phase P0` passed P0-01–05 with actionlint 1.7.7 and Gitleaks 8.30.1. Also ran `scripts/check build`, `scripts/check fmt`, and `scripts/check lint` in a fresh source-only copy with an empty target directory (unborn branch). Local evidence only. |
| P1 | code_complete | 2026-11-24. `scripts/check stack --phase P1` passed P1-01/02 with pinned PostgreSQL 17.7 and the Rust integration peer, including repeat startup and health. `scripts/check conformance --phase P1` passed P1-03/04, covering lost responses and six defective implementations. Integrations implement the service observer and run `integration_conformance::check`. |
| P2 | code_complete | `scripts/check conformance --phase P2`, Clippy and full local P0 checks passed. Four table-driven tests cover P2-01–14, both suites, RFC B.2.6, unmodified MPAS vectors and independent Node-signed SIWK vectors. See `conformance/signatures/README.md` for MPAS revision and ECDSA reproduction rules. |
| P2A | in_progress | `scripts/check unit --phase P2A` passed issuer checks P2A-01/02/07 with EdDSA and ES256. Contract evidence and external hook are in [admission-evidence.md](admission-evidence.md). Both unconfigured network commands returned 77. All OMATrust implementation and acceptance are deferred by operator instruction. Issuer-only P2A clears the local dependency for P4 when P3 passes. |
| P2B | code_complete | `scripts/check stack --phase P2B` passed P2B-01–03 against pinned Keycloak 26.4.7 with a clean realm, real TLS and both signing suites. See [Keycloak settings and evidence](../../../deploy/local/keycloak/README.md). The subsequent P6A-14 run repeated AC-12 with the persistent provider. |
| P3 | code_complete | `scripts/check stack --phase P3` passed on real PostgreSQL 17.7 with test integration and without an integration. [Crash, retry and restart evidence](persistence-evidence.md). OMATrust parts of P3-12/13 are deferred. |
| P4 | code_complete | On 2026-11-28 `scripts/check stack --phase P4` passed after removal of the process-wide counter (D28), including issuer quota rejection, concurrent operations, retry and credential isolation in both provider configurations. OMATrust remains deferred. Prior run: `scripts/check stack --phase P4` passed in isolated Compose projects with and without an integration. Signed Ed25519/P-256 signup and renewal, real restart after a lost response, concurrent requests, nonce replay, status and reservation checks, single-use JTI, quota, credential isolation and the then-configured global rate limit ran through public HTTP. The test seeds account states in PostgreSQL before the P6 admin API exists. P4-26/27 and OMATrust portions of mixed cases are deferred. |
| P5 | code_complete | `scripts/check ci --phase P5` passed the startup route-collision check and real-stack enrollment/removal scenarios, including restricted codes, replay, a locked-account retry, service observation, interrupted removal and reconciliation. A replacement key retained the original account and user. Re-enrolling an original key required a fresh authorization. OMATrust portions remain deferred. |
| P6 | code_complete (current scope) | `scripts/check stack --phase P6` passed with and without the integration. The two live providers refused signed direct-token requests while pending and issued an ES256 ID token after approval. The same run covered the separate operator listener, bound recovery, removal, issuer limits, filtered bulk locking, interrupted operations, scheduled abandonment and refusal to configure approval with an incompatible integration. The OMATrust portions of P6-08/09 are deferred. |
| P6A | code_complete (current scope) | Real configured Keycloak, an independent private_key_jwt relying party, PostgreSQL, key rotation and logout delivery passed. `scripts/check ci --phase P6A` passed with an opaque UserInfo bearer and signed ID token. OMATrust-specific checks are deferred. See [local OIDC evidence](oidc-evidence.md). |
| P7 | code_complete (current scope) | On 2026-11-28 the pinned-toolchain workspace tests, formatter, Clippy and `scripts/check stack --phase P7` passed with reordered query-parameter coverage and native callback recognition after signed completion. The existing client returns `BrowserRequired` on an HTML page. The opt-in generic service-page continuation is exercised by the downstream relying party. `scripts/check ci --phase P7` passed with a real TLS provider, both device suites and separate native processes. Cases include signing DER, repeated issuer admission, signed enrollment, independent direct tokens, cookie-bound redirects, wrong client/issuer, callback modes and state, renewal after process death, and rejection of a stale writer. OMATrust admission and iOS device validation are external. P7-25 (2026-11-30): the client unit tests and `scripts/check ci --phase P7` passed. The stock relying-party integration in did-chat P1/I2 exercised the opt-in page, per-attempt jar and HTTPS fragment callback. On 2026-12-04, `scripts/check ci --phase P7` passed seven client unit tests and the signed TLS stack. P7-26 compared every HTTP 500–599 with the OAuth callback `server_error`, retained status and delay, and checked the signed-signup exception alongside the same 503 on other requests. The tests covered proxy bodies, SIWK refusals, local signer outcomes and OS randomness errors. |
| P8 | not_started | P6A and P7 have passed within scope. Integrated acceptance is pending. The OMATrust hook is deferred by operator direction. |
| P9 | not_started | Phase acceptance depends on P8. The separate standalone provider release image and its restart smoke test are recorded in [OIDC evidence](oidc-evidence.md). |

Code completion does not settle production decisions or authorize deployment. Each phase's change is committed, pushed, and reviewed as one pull request under orchestration.md, which governs every GitHub and host action after this plan.
