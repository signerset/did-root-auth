# P3 local evidence

On 2026-11-24, `scripts/check stack --phase P3` initialized a fresh PostgreSQL 17.7 instance, ran the Rust storage API tests, restarted the database, applied migrations again and verified retained reservations and spent admission tokens. The normal harness uses the same test integration as P1 and generates fresh Ed25519 and P-256 keys. `scripts/check ci --phase P0` passed after the storage changes.

| Operation and state | Local evidence |
| --- | --- |
| Signup, reserved | A lookup timed out. A separate run injected a failed create before the write and then a lost response after it. Reopening the database connection resumed the same ID and located the single created user. |
| Signup, account created | A committed session creation lost its response. A retry located its original session and device, and regenerated a token. The service rejected the retained earlier token. |
| Signup/enroll, session created and completed | The guard committed the enrollment before issuing credentials. Equivalent DID encodings reached the same enrollment. Removal and re-enrollment allocated a different enrollment and session ID. |
| Enroll, reserved | A lost session response resumed by device. Concurrent claims of a single code admitted one key. A different code conflicted with a pending operation. |
| Remove, revoking and session revoked | Losing the response after each upstream write left the durable step unchanged. Repeating the step safely completed it. Credential issuance stopped as soon as removal began. |
| Remove, device removed | Reconciliation completed the final local transaction and service observation confirmed deletion. |
| Abandonment | A signup lost its session-creation response. Reconciliation preserved it before expiry. At expiry, cleanup found and revoked the session, removed the device and locked the created user. The account DID, provenance, consumed token and quota usage persisted. |
| No integration | A failing nonce insert rolled back each signup, enrollment and removal transaction. Repeated successful requests returned the original result to an authorized signer. Restarting PostgreSQL retained the original account reservation. |

Quota counts committed signup reservations. Abandonment keeps the count and the used JTI. This conservative accounting prevents repeated unfinished signups from recycling a quota slot. Only trusted-issuer quota and provenance are in the current release scope.

The tests also checked independent concurrent nonce claims and pruning strictly after retention, competing username/JTI/quota reservations, uniqueness checks on adoption of upstream users and sessions already claimed elsewhere, and the absence of a credential column. All service interactions in the storage adapter use the generic integration trait. The startup schema and the tests are under `crates/did-login/migrations` and `crates/test-clients/tests/persistence.rs`.
