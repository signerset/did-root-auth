//! Offline issuer admission verification. The account transaction owns JTI consumption.
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;

pub struct TrustedKey {
    pub issuer: String,
    pub kid: Option<String>,
    pub algorithm: Algorithm,
    pub public_key: DecodingKey,
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    jti: String,
    iat: i64,
    exp: i64,
    sub: Option<String>,
    #[serde(rename = "ref")]
    reference: Option<String>,
}

pub struct Admission {
    pub issuer: String,
    pub jti: String,
    pub reference: Option<String>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct AdmissionInvalid;

pub fn verify(
    token: &str,
    keys: &[TrustedKey],
    audience: &str,
    did: &str,
    now: i64,
    max_seconds: u32,
) -> Result<Admission, AdmissionInvalid> {
    let header = decode_header(token).map_err(|_| AdmissionInvalid)?;
    if header.typ.as_deref() != Some("siwk-admission+jwt")
        || !matches!(header.alg, Algorithm::EdDSA | Algorithm::ES256)
    {
        return Err(AdmissionInvalid);
    }
    for key in keys
        .iter()
        .filter(|k| k.algorithm == header.alg && (header.kid.is_none() || k.kid == header.kid))
    {
        let mut validation = Validation::new(key.algorithm);
        validation.set_audience(&[audience]);
        validation.set_issuer(&[&key.issuer]);
        // Use the transaction's clock for strict time and lifetime checks.
        validation.validate_exp = false;
        validation.leeway = 0;
        let Ok(decoded) = decode::<Claims>(token, &key.public_key, &validation) else {
            continue;
        };
        let c = decoded.claims;
        if c.iss == key.issuer
            && c.aud == audience
            && !c.jti.is_empty()
            && c.iat <= now
            && now < c.exp
            && c.exp
                .checked_sub(c.iat)
                .is_some_and(|ttl| ttl > 0 && ttl <= i64::from(max_seconds))
            && c.sub.as_deref().is_none_or(|subject| subject == did)
        {
            return Ok(Admission {
                issuer: c.iss,
                jti: c.jti,
                reference: c.reference,
            });
        }
    }
    Err(AdmissionInvalid)
}
