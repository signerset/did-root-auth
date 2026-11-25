# Signature conformance

The RFC 9421 Appendix B.2.6 vector and three MPAS HTTP vectors are verbatim from MPAS revision `8db41a23138cba480b6c7d7c8d649154b7d4cfc0`. The Rust code ports the covered components, strict structured-field serialization, digest, DID/JWK checks and suite rules from `sdk/protocol/src/lib/{rfc9421,did-jwk,signature-suites}.ts`. MPAS-LICENSE applies to the port and inherited material. The SIWK tag, required algorithm, account identifier rules, verification order, and skew on expiry follow SIWK §3. The RFC's published test seed and the public MPAS fixture keys are for conformance only.

The two SIWK vectors were signed separately with Node's crypto implementation. The ECDSA known-answer signatures are fixed verification inputs. A new ECDSA signature may use a different nonce and must verify the same base. Run `scripts/check conformance --phase P2`.
