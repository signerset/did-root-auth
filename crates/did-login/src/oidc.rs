//! Token issuance primitives shared by the fixture provider and the durable service.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Call only when inserting a previously unissued subject. All subsequent issuance
/// must read the stored mapping, including when the derivation secret has rotated.
pub fn derive_subject(secret: &[u8; 32], account_id: &str, sector: Option<&str>) -> String {
    let input = match sector {
        Some(sector) => json!(["siwk-sub-v1", "pairwise", sector, account_id]),
        None => json!(["siwk-sub-v1", "public", account_id]),
    };
    // All input elements are strings. Serde JSON's compact UTF-8 encoding of
    // this string array has the same escaping and element order as RFC 8785.
    let mut hmac = Hmac::<Sha256>::new_from_slice(secret).expect("fixed length HMAC key");
    hmac.update(input.to_string().as_bytes());
    format!("{:x}", hmac.finalize().into_bytes())
}

pub fn code_verifier_digest(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
}

pub struct TokenSigner {
    key: EncodingKey,
    header: Header,
}
impl TokenSigner {
    pub fn rsa(kid: &str, pem: &[u8]) -> Result<Self, jsonwebtoken::errors::Error> {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.into());
        Ok(Self {
            key: EncodingKey::from_rsa_pem(pem)?,
            header,
        })
    }
    pub fn id_token(&self, claims: &Value) -> Result<String, jsonwebtoken::errors::Error> {
        encode(&self.header, claims, &self.key)
    }
    pub fn userinfo_token(&self, claims: &Value) -> Result<String, jsonwebtoken::errors::Error> {
        let mut header = self.header.clone();
        header.typ = Some("at+jwt".into());
        encode(&header, claims, &self.key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn p6a_subject_known_answers() {
        let mut key = [0; 32];
        for (i, v) in key.iter_mut().enumerate() {
            *v = i as u8;
        }
        assert_eq!(
            derive_subject(&key, "did:example:AaZ", None),
            "dd84ad30f3e3cedda6584aa393ac3817b609df670d14e7ccee20fd0633f52bf4"
        );
        assert_eq!(
            derive_subject(&key, "did:example:AaZ", Some("service.example")),
            "2999a23447aef7791ae51c40a2c555b7afd758158647f2b7fde5db7a7ba2d896"
        );
        assert_ne!(
            derive_subject(&key, "did:example:AaZ", None),
            derive_subject(&key, "did:example:aaz", None)
        );
    }
}
