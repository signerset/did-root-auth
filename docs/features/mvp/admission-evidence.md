# P2A admission evidence

The implemented admission verifier accepts configured trusted issuers. `scripts/check ci --phase P2A` exercised EdDSA and ES256 tokens, issuer and key selection, audience, lifetime, type, malformed claims and invalid signatures. P3 and P4 exercised replay, quota and atomic admission consumption in PostgreSQL.

OMATrust is deferred in full. The runtime does not offer it as a signup mode. Local work assumes the dependency passes for sequencing. No verifier, RPC client or attestation fixtures are part of this implementation.

`scripts/check network --phase P2A` and `scripts/check network --phase P8` invoke the external executable in `SIWK_OMATRUST_NETWORK_CHECK` with the corresponding test ID. With the hook unset, each returned 77 (unexecuted). The external gate has no acceptance result.
