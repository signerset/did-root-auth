use crate::{Error, PublicKey, object};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Map, Value};
use sfv::{Dictionary, FieldType, InnerList, ListEntry, Parser};
use sha2::{Digest, Sha256};

const COMPONENTS: [&str; 3] = ["@method", "@path", "content-digest"];

pub struct Request<'a> {
    pub method: &'a str,
    /// The HTTP path in its original escaped form, without the query string.
    pub path: &'a str,
    pub content_type: &'a str,
    pub content_digest: &'a str,
    pub signature_input: &'a str,
    pub signature: &'a str,
    pub body: &'a [u8],
}

pub struct Policy<'a> {
    pub issuer: &'a str,
    pub request_type: &'a str,
    pub now: i64,
    pub skew_seconds: u32,
}

/// Evidence of a valid signature only. The caller must check enrollment, account
/// state and endpoint preconditions, then claim (canonical_did, nonce) atomically.
pub struct Verified {
    pub canonical_did: String,
    pub did: String,
    pub nonce: String,
    pub created: i64,
    pub expires: i64,
    pub body: Map<String, Value>,
}

pub fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(body)))
}

pub(crate) fn base<'a>(
    fields: impl IntoIterator<Item = (&'a str, &'a str)>,
    parameters: &str,
) -> String {
    let mut output = String::new();
    for (name, value) in fields {
        output.push_str(&format!("\"{name}\": {value}\n"));
    }
    output.push_str(&format!("\"@signature-params\": {parameters}"));
    output
}

fn dictionary(raw: &str, error: Error) -> Result<Dictionary, Error> {
    Parser::new(raw).parse().map_err(|_| error)
}

fn string<'a>(input: &'a InnerList, name: &str) -> Result<&'a str, Error> {
    input
        .params
        .get(name)
        .and_then(|v| v.as_string())
        .map(|v| v.as_str())
        .ok_or(Error::SignatureMissing)
}

fn integer(input: &InnerList, name: &str) -> Result<i64, Error> {
    input
        .params
        .get(name)
        .and_then(|v| v.as_integer())
        .map(i64::from)
        .ok_or(Error::SignatureMissing)
}

pub fn verify(request: &Request<'_>, policy: &Policy<'_>) -> Result<Verified, Error> {
    let missing = Error::SignatureMissing;
    let inputs = dictionary(request.signature_input, missing)?;
    let mut candidates = inputs.iter().filter_map(|(label, entry)| match entry {
        ListEntry::InnerList(input) if string(input, "tag") == Ok("siwk-v1") => {
            Some((label, input))
        }
        _ => None,
    });
    let (label, input) = candidates.next().ok_or(missing)?;
    if candidates.next().is_some()
        || input.items.len() != COMPONENTS.len()
        || !input.items.iter().zip(COMPONENTS).all(|(item, name)| {
            item.params.is_empty()
                && item
                    .bare_item
                    .as_string()
                    .is_some_and(|v| v.as_str() == name)
        })
    {
        return Err(missing);
    }
    let signatures = dictionary(request.signature, missing)?;
    let Some(ListEntry::Item(signature)) = signatures.get(label) else {
        return Err(missing);
    };
    if !signature.params.is_empty() {
        return Err(missing);
    }
    let signature = signature.bare_item.as_byte_sequence().ok_or(missing)?;
    let (did, alg, nonce) = (
        string(input, "keyid")?,
        string(input, "alg")?,
        string(input, "nonce")?,
    );
    let (created, expires) = (integer(input, "created")?, integer(input, "expires")?);
    let key = PublicKey::from_did(did)?;
    if key.algorithm() != alg {
        return Err(Error::AlgorithmMismatch);
    }
    if request.content_digest.is_empty() {
        return Err(Error::DigestMismatch);
    }
    let parameters = vec![ListEntry::InnerList(input.clone())]
        .serialize()
        .ok_or(missing)?;
    let message = base(
        COMPONENTS.into_iter().zip([
            request.method,
            request.path,
            request.content_digest.trim_matches([' ', '\t']),
        ]),
        &parameters,
    );
    key.verify(message.as_bytes(), signature)?;
    let skew = i64::from(policy.skew_seconds);
    if expires <= created
        || expires - created > 60
        || created > policy.now.saturating_add(skew)
        || expires < policy.now.saturating_sub(skew)
    {
        return Err(Error::SignatureExpired);
    }
    let digests = dictionary(request.content_digest, Error::DigestMismatch)?;
    let Some(ListEntry::Item(digest)) = digests.get("sha-256") else {
        return Err(Error::DigestMismatch);
    };
    if !digest.params.is_empty()
        || digest.bare_item.as_byte_sequence() != Some(&Sha256::digest(request.body)[..])
    {
        return Err(Error::DigestMismatch);
    }
    let body = object(request.body)?;
    let member = |name| body.get(name).and_then(Value::as_str);
    if request.method != "POST"
        || !request
            .content_type
            .split(';')
            .next()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
        || member("version") != Some("1")
        || member("type") != Some(policy.request_type)
        || (if policy.request_type == "RegisterRequest" {
            body.contains_key("account_id")
        } else {
            member("account_id").is_none()
        })
    {
        return Err(Error::InvalidRequest);
    }
    if member("audience") != Some(policy.issuer) {
        return Err(Error::AudienceMismatch);
    }
    if member("did") != Some(did) {
        return Err(Error::IdentityMismatch);
    }
    Ok(Verified {
        canonical_did: key.canonical_did(),
        did: did.into(),
        nonce: nonce.into(),
        created,
        expires,
        body,
    })
}
