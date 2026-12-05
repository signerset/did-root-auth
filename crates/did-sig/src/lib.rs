//! SIWK request signatures and public key identifiers.
mod json;
mod key;
mod request;
mod sign;
pub use sign::Prepared;
#[cfg(test)]
mod tests;
pub use json::object;
pub use key::PublicKey;
pub use request::{Policy, Request, Verified, content_digest, verify};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Error {
    SignatureMissing,
    SignatureInvalid,
    SignatureExpired,
    AlgorithmMismatch,
    DigestMismatch,
    InvalidRequest,
    AudienceMismatch,
    IdentityMismatch,
}

impl Error {
    pub fn code(self) -> &'static str {
        match self {
            Self::SignatureMissing => "signature_missing",
            Self::SignatureInvalid => "signature_invalid",
            Self::SignatureExpired => "signature_expired",
            Self::AlgorithmMismatch => "algorithm_mismatch",
            Self::DigestMismatch => "digest_mismatch",
            Self::InvalidRequest => "invalid_request",
            Self::AudienceMismatch => "audience_mismatch",
            Self::IdentityMismatch => "identity_mismatch",
        }
    }
}
