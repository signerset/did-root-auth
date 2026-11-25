use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::VerifyingKey as EdKey;
use p256::ecdsa::{VerifyingKey as EcKey, signature::Verifier};
use serde_json::{Value, json};

use crate::{Error, object};

pub enum PublicKey {
    Ed25519(EdKey),
    P256(EcKey),
}

impl PublicKey {
    pub fn from_did(did: &str) -> Result<Self, Error> {
        let encoded = did
            .strip_prefix("did:jwk:")
            .ok_or(Error::AlgorithmMismatch)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| Error::AlgorithmMismatch)?;
        let jwk = object(&bytes).map_err(|_| Error::AlgorithmMismatch)?;
        let invalid = Error::AlgorithmMismatch;
        if ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]
            .iter()
            .any(|member| jwk.contains_key(*member))
        {
            return Err(invalid);
        }
        let coordinate = |name: &str| -> Result<[u8; 32], Error> {
            let text = jwk.get(name).and_then(Value::as_str).ok_or(invalid)?;
            URL_SAFE_NO_PAD
                .decode(text)
                .map_err(|_| invalid)?
                .try_into()
                .map_err(|_| invalid)
        };
        let x = coordinate("x")?;
        let key = match (
            jwk.get("kty").and_then(Value::as_str),
            jwk.get("crv").and_then(Value::as_str),
        ) {
            (Some("OKP"), Some("Ed25519")) => {
                let key = EdKey::from_bytes(&x).map_err(|_| invalid)?;
                if key.is_weak() || key.to_edwards().compress().to_bytes() != x {
                    return Err(invalid);
                }
                Self::Ed25519(key)
            }
            (Some("EC"), Some("P-256")) => {
                let y = coordinate("y")?;
                let mut point = [0; 65];
                point[0] = 4;
                point[1..33].copy_from_slice(&x);
                point[33..].copy_from_slice(&y);
                Self::P256(EcKey::from_sec1_bytes(&point).map_err(|_| invalid)?)
            }
            _ => return Err(invalid),
        };
        let alg = match key {
            Self::Ed25519(_) => "EdDSA",
            Self::P256(_) => "ES256",
        };
        if jwk.get("alg").is_some_and(|v| v.as_str() != Some(alg))
            || jwk.get("use").is_some_and(|v| v.as_str() != Some("sig"))
        {
            return Err(invalid);
        }
        if let Some(ops) = jwk.get("key_ops") {
            let ops = ops.as_array().ok_or(invalid)?;
            let verify = ops.iter().filter(|v| v.as_str() == Some("verify")).count();
            let sign = ops.iter().filter(|v| v.as_str() == Some("sign")).count();
            if verify != 1 || sign > 1 || ops.len() != verify + sign {
                return Err(invalid);
            }
        }
        Ok(key)
    }

    pub fn algorithm(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "ed25519",
            Self::P256(_) => "ecdsa-p256-sha256",
        }
    }

    pub fn canonical_did(&self) -> String {
        let jwk = match self {
            Self::Ed25519(key) => {
                json!({"crv":"Ed25519","kty":"OKP","x":URL_SAFE_NO_PAD.encode(key.as_bytes())})
            }
            Self::P256(key) => {
                let bytes = key.to_encoded_point(false);
                let point = bytes.as_bytes();
                json!({"crv":"P-256","kty":"EC","x":URL_SAFE_NO_PAD.encode(&point[1..33]),"y":URL_SAFE_NO_PAD.encode(&point[33..])})
            }
        };
        format!("did:jwk:{}", URL_SAFE_NO_PAD.encode(jwk.to_string()))
    }

    pub fn verify(&self, message: &[u8], raw: &[u8]) -> Result<(), Error> {
        let invalid = Error::SignatureInvalid;
        match self {
            Self::Ed25519(key) => key.verify_strict(
                message,
                &ed25519_dalek::Signature::from_slice(raw).map_err(|_| invalid)?,
            ),
            Self::P256(key) => {
                return key
                    .verify(
                        message,
                        &p256::ecdsa::Signature::from_slice(raw).map_err(|_| invalid)?,
                    )
                    .map_err(|_| invalid);
            }
        }
        .map_err(|_| invalid)
    }
}
