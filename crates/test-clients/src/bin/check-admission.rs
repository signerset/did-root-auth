//! Read generated test inputs from stdin; return only pass/fail, never the token.
use did_login::issuer::{TrustedKey, verify};
use jsonwebtoken::{Algorithm, DecodingKey};
use serde::Deserialize;
use std::{io, process::ExitCode};

#[derive(Deserialize)]
struct Input {
    jwt: String,
    public_pem: String,
    alg: String,
    issuer: String,
    audience: String,
    did: String,
    now: i64,
    expected: bool,
    reference: Option<String>,
}
fn main() -> ExitCode {
    let sample: Input = match serde_json::from_reader(io::stdin().lock()) {
        Ok(v) => v,
        Err(_) => return ExitCode::FAILURE,
    };
    let pair = match sample.alg.as_str() {
        "EdDSA" => (
            Algorithm::EdDSA,
            DecodingKey::from_ed_pem(sample.public_pem.as_bytes()),
        ),
        "ES256" => (
            Algorithm::ES256,
            DecodingKey::from_ec_pem(sample.public_pem.as_bytes()),
        ),
        _ => return ExitCode::FAILURE,
    };
    let Ok(key) = pair.1 else {
        return ExitCode::FAILURE;
    };
    let trusted = TrustedKey {
        issuer: sample.issuer.clone(),
        public_key: key,
        algorithm: pair.0,
        kid: Some("test".into()),
    };
    let outcome = verify(
        &sample.jwt,
        &[trusted],
        &sample.audience,
        &sample.did,
        sample.now,
        600,
    );
    let ok = match outcome {
        Ok(value) => {
            sample.expected
                && value.jti == "sample"
                && value.issuer == sample.issuer
                && value.reference == sample.reference
        }
        Err(_) => !sample.expected,
    };
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
