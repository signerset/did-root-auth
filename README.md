# did-root-auth

Generic key-based OpenID Provider, SIWK libraries, and local test peers.

## License

did-root-auth is licensed under the [Apache License 2.0](LICENSE). Third-party
code and fixtures retain their own terms. See the [MPAS license](conformance/signatures/MPAS-LICENSE)
for the upstream signature code and fixtures.

## Local validation

Use Rust 1.100.0 with rustfmt and Clippy, Python 3.9 or newer, Git, actionlint 1.7.7, and Gitleaks 8.30.1. Run from this repository.

```sh
scripts/check build
scripts/check fmt
scripts/check lint
scripts/check unit --phase P0
scripts/check conformance
scripts/check stack
scripts/check acceptance
scripts/check ci
```

Every runner accepts `--phase`. A selection without checks prints `no tests` and exits 3. Build, formatting, and lint are workspace checks owned by P0. The aggregate runs each implemented check and stops on the first failure. `scripts/ci-tools` installs checksum-verified validation tools into the disposable Linux CI workspace.

## Provider configuration

`cargo run --locked --bin check-config` validates the common settings. `DID_LOGIN_ISSUER` is required and must be an exact HTTPS origin. Leaving `DID_LOGIN_SIGNUP_MODES` unset closes signup. Configure `issuer` or the optional `approval` mode where the integration supports it. Development-only `open` also requires `DID_LOGIN_DEVELOPMENT=true`. OMATrust is deferred.

Build the standalone release image locally from the provider checkout with `docker build -f deploy/Dockerfile -t did-login:local .`. It runs the generic `did-login` binary as UID/GID 65532. Supply the configured private database and operator credential files readable by that UID, and persist `/var/lib/did-login` with its database across restarts. Include the image digest and source revision in the operator’s release record.

For provider-side signup decisions, set `DID_LOGIN_SIGNUP_MODES=evaluation` as the sole mode. Set `DID_LOGIN_EVALUATION_URL` to the exact HTTPS AuthZEN endpoint and `DID_LOGIN_EVALUATION_KEY_FILE` to a dedicated Ed25519 or P-256 PKCS#8 PEM private key. Register its public canonical did:jwk with the decision service for this provider's issuer. A private CA can be added with `DID_LOGIN_EVALUATION_CA_FILE`. New applicants omit the admission field. A decision of false returns `signup_closed`; an unavailable or invalid response returns `upstream_unavailable`. The provider admits up to four concurrent decisions across replicas. It releases the PostgreSQL connection and the per-DID lock while waiting. See [provider key custody and rotation](docs/operations/secrets.md).

The plan records the licence decision O4, operator witness and proof choices O11/O12, and the URL-to-key recheck policy O16. Test defaults for token lifetimes and pairwise subjects follow MVP §17.1. Matrix integration decisions belong to DID-chat.

## Integration conformance

Implement the `did_login::integration::Integration` trait and the service-side `integration_conformance::Observe` checks. Call `integration_conformance::check` against a fresh synthetic username and a reserved device ID. `scripts/check conformance --phase P1` exercises the reference service and defective variants.

`deploy/local/stack up` starts the disposable PostgreSQL and integration peer. Add `--second` for the isolated second instance. `stop` retains its state, and `clean` removes that project’s volumes and generated credential.
