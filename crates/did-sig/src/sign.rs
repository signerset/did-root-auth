use crate::{Error, PublicKey, content_digest, request::base};
use base64::{Engine, engine::general_purpose::STANDARD};
use sfv::{FieldType, Item, StringRef};

/// Bytes for a platform signer, plus the two headers fixed before signing.
/// The private key stays with the caller.
pub struct Prepared {
    pub message: String,
    pub signature_input: String,
    pub content_digest: String,
}

impl Prepared {
    pub fn new(
        path: &str,
        body: &[u8],
        did: &str,
        nonce: &str,
        created: i64,
        expires: i64,
    ) -> Result<Self, Error> {
        if !path.starts_with('/')
            || path.contains(['?', '#', '\n', '\r'])
            || !matches!(expires.checked_sub(created), Some(1..=60))
            || sfv::Integer::try_from(created).is_err()
            || sfv::Integer::try_from(expires).is_err()
        {
            return Err(Error::InvalidRequest);
        }
        let key = PublicKey::from_did(did)?;
        let nonce = StringRef::from_str(nonce).map_err(|_| Error::InvalidRequest)?;
        let nonce = Item::new(nonce.to_owned()).serialize();
        let parameters = format!(
            "(\"@method\" \"@path\" \"content-digest\");created={created};expires={expires};keyid=\"{did}\";nonce={nonce};tag=\"siwk-v1\";alg=\"{}\"",
            key.algorithm()
        );
        let digest = content_digest(body);
        let message = base(
            [
                ("@method", "POST"),
                ("@path", path),
                ("content-digest", &digest),
            ],
            &parameters,
        );
        Ok(Self {
            message,
            signature_input: format!("siwk={parameters}"),
            content_digest: digest,
        })
    }
    pub fn signature_header(&self, raw: &[u8; 64]) -> String {
        format!("siwk=:{}:", STANDARD.encode(raw))
    }
}
