# Provider key custody and rotation

The provider operator owns these steps. A human generates, reads and restores real credentials using a protected console and private files. Keep private material out of command arguments, output, logs and support records. Record public key IDs, dates, environment and verification results. Protect custody and backups from the same staff access being revoked.

| Material | Running copy | Authoritative backup |
| --- | --- | --- |
| OIDC signing keys | Per-key files in `DID_LOGIN_PRIVATE_DIR`; public keys, signing state and last issued expiry in PostgreSQL | Encrypted, access-controlled snapshot of private directory and provider database at the same recovery point |
| Subject generation secret | Exactly 32 raw bytes in `subject.secret` under the private directory | Coordinated snapshot including `oidc_subjects`, reservations, enrollments and sectors; separate encrypted offline binary copy; trusted per-issuer, per-generation check held independently of both copies |
| Operator bearer and database login | Operator credential file on the private listener and configured database password file | Environment-specific password-manager entries and encrypted deployment backup |
| Evaluation caller | Dedicated PKCS#8 Ed25519 or P-256 file at `DID_LOGIN_EVALUATION_KEY_FILE`; public DID registered by decision-service operator | Operator vault and protected offline copy of the caller key, target URI and allowed provider issuer |
| Admission issuer and client authentication | Issuer holds its private invitation key; provider trusts its public key. Confidential OIDC client holds its own secret or assertion key | Issuer/client operator vault. Preserve public registrations, quotas, sector, callback and provider database. For a client secret keep the client's recoverable copy; the provider stores a hash. |

**Signing keys.** Rotate annually and on suspected exposure. On the private listener send authenticated JSON to `POST /admin/v1/operations`; read the bearer from its protected file in the requesting process. Send `{"operation":"publish_key","algorithm":"RS256"}` (or the registered signing algorithm), record the returned public `kid`, and confirm discovery's JWKS contains both keys. Allow relying parties to refresh their caches. Send `{"operation":"activate_key","kid":"<new kid>"}`; activation retires the previous active key of the same algorithm. Verify new issuance and delivery at a registered service, and verify a previously issued, still-valid token. Retired public keys remain discoverable until the last recorded token expiry; relying parties can also cache them. For suspected compromise coordinate immediate rejection of the old key and review/revoke affected sessions at relying parties. Retirement alone cannot withdraw cached trust. Keep every live replica on the same private key set before activation.

### Subject secret backup and restore

Keep the original 32 binary bytes for the lifetime of the installation. After first initialization and before admitting accounts, make a coordinated database/private-volume snapshot. For an existing installation, establish the baseline from the verified running generation at the next coordinated backup. Copy the raw `subject.secret` separately into an encrypted offline store with independent access and decryption credentials. Save it as a binary attachment. Record the exact issuer, generation, date and snapshot identifier in the operator inventory.

On the protected host, record a check from the running installation’s original file. Store this non-secret manifest in an integrity-protected operator record separate from both secret copies. The checker uses HMAC-SHA-256 with the raw secret as key and UTF-8 `siwk-subject-secret-check-v1`, a zero byte and the exact issuer as the message. It reads only standard input and refuses to overwrite an existing check. A human runs these commands with shell tracing off.

```sh
scripts/subject-secret-check record "$issuer" "$new_manifest" < "$provider_private/subject.secret"
```

Independently retrieve the trusted check and restore the offline attachment to a private encrypted workspace. Verify **both** the restored attachment and the subject secret in the recovered snapshot before bringing up a replacement provider.

```sh
(
  set -eu
  scripts/subject-secret-check verify "$issuer" "$trusted_manifest" < "$offline_restore/subject.secret"
  scripts/subject-secret-check verify "$issuer" "$trusted_manifest" < "$restored_volume/subject.secret"
)
```

On mismatch or missing data, stop issuance and locate the correct generation. Keep the original check. Restore the database, registrations and other private keys at the same recovery point. In isolation sign in to an established service and compare its recorded issuer and subject. The check proves the secret bytes match; the sign-in verifies the stored mappings. Remove temporary plaintext copies from the encrypted workspace after the drill.

Replace the secret only after suspected exposure. Quiesce all replicas, take a coordinated snapshot, and rehearse replacement on an isolated restore. Install a fresh random 32-byte binary file atomically with the original owner and permissions. Record a new generation and independent offline copy and verify both. Previously issued public and pairwise subjects come from `oidc_subjects`. Confirm those exact subjects and issuance for a previously unused account/sector before repeating the cutover. Retain the manifests by generation: an earlier secret alone cannot recover mappings first issued by a later generation.

**Other credentials.** Rotate after suspected exposure or a change in staff with access. Replace the operator bearer on all replicas and recreate them; check a private administrative request with the replacement and refusal with the retired credential. For the database, coordinate the role-password change and consumer file, recycle connections, and verify fresh connections with the replacement. For `client_secret_basic`, coordinate the client's cutover with `change_service` using the **same full registration** plus the new `client_secret`. Verify a fresh code exchange for the same subject. For an issuer trust change update the public issuer file and any database override set by `set_issuers`. Preserve issuer identity, quotas and reservations. Test a new short-lived invitation and refusal after the old trust is withdrawn. For an optional integration backend, rotate its own service credential with its operator, update the provider configuration and exercise issuance and revocation on a test account.

**Evaluation caller.** Register the replacement public DID alongside the old one for the same caller and exact resource. Replace the mounted private file and recreate the provider. Confirm a signed decision for a test signup and continued returning-user sign-in. Remove the old public DID on all decision replicas and verify authenticated requests with it are refused. On suspected compromise withdraw old trust as soon as feasible; a temporary signup outage does not require closing returning-user sign-in. The decision service receives only the public key.

Keep issuer, registered sector, accounts and stored subject mappings together during a host move. Before serving traffic from the new host, perform sign-in with a previously enrolled key and verify the exact issuer/subject at the relying party. An issuer or sector rename requires a separately verified mapping and rollback.
