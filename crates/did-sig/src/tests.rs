use super::*;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sfv::{Dictionary, FieldType, Parser};

fn fixture(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/signatures")
        .join(format!("{name}.json"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn signature_bytes(field: &str) -> Vec<u8> {
    let dict: Dictionary = Parser::new(field).parse().unwrap();
    let sfv::ListEntry::Item(item) = dict.values().next().unwrap() else {
        panic!("signature item expected")
    };
    item.bare_item.as_byte_sequence().unwrap().to_vec()
}

fn parameters(field: &str) -> String {
    let dict: Dictionary = Parser::new(field).parse().unwrap();
    vec![dict.values().next().unwrap().clone()]
        .serialize()
        .unwrap()
}

#[test]
fn p2_01_rfc9421_b26() {
    let f = fixture("rfc9421-b2.6");
    let req = &f["request"];
    let fields = f["fields"].as_array().unwrap().iter().map(|v| {
        let name = v.as_str().unwrap();
        let value = match name {
            "@path" => req["url"]
                .as_str()
                .unwrap()
                .strip_prefix("https://example.com")
                .unwrap()
                .split('?')
                .next()
                .unwrap(),
            "@method" => req["method"].as_str().unwrap(),
            "@authority" => req["headers"]["host"].as_str().unwrap(),
            _ => req["headers"][name].as_str().unwrap(),
        };
        (name, value)
    });
    let msg = request::base(fields, &parameters(f["signatureInput"].as_str().unwrap()));
    assert_eq!(msg, f["signatureBase"]);
    let seed = URL_SAFE_NO_PAD
        .decode(f["privateJwk"]["d"].as_str().unwrap())
        .unwrap();
    let signer = SigningKey::from_bytes(&seed.try_into().unwrap());
    let sig = signer.sign(msg.as_bytes());
    assert_eq!(
        sig.to_bytes().as_slice(),
        signature_bytes(f["signature"].as_str().unwrap())
    );
    PublicKey::Ed25519(signer.verifying_key())
        .verify(msg.as_bytes(), &sig.to_bytes())
        .unwrap();
}

#[test]
fn p2_02_03_mpas_original_vectors() {
    for name in [
        "mpas-v1-ed25519",
        "mpas-v1-ed25519-explicit-alg",
        "mpas-v1-p256",
    ] {
        let f = fixture(name);
        let body = f["request"]["body"].as_str().unwrap();
        let digest = content_digest(body.as_bytes());
        assert_eq!(digest, f["contentDigest"]);
        let msg = request::base(
            [
                ("@method", "POST"),
                ("@path", f["request"]["path"].as_str().unwrap()),
                ("content-digest", &digest),
            ],
            &parameters(f["signatureInput"].as_str().unwrap()),
        );
        assert_eq!(msg, f["signatureBase"]);
        let key = PublicKey::from_did(f["did"].as_str().unwrap()).unwrap();
        assert_eq!(key.canonical_did(), f["did"]);
        if name.contains("ed25519") {
            let known = fixture("mpas-ed25519-test-key");
            let seed = URL_SAFE_NO_PAD
                .decode(known["privateJwk"]["d"].as_str().unwrap())
                .unwrap();
            let signer = SigningKey::from_bytes(&seed.try_into().unwrap());
            assert_eq!(
                signer.sign(msg.as_bytes()).to_bytes().as_slice(),
                signature_bytes(f["signature"].as_str().unwrap())
            );
        }
        key.verify(
            msg.as_bytes(),
            &signature_bytes(f["signature"].as_str().unwrap()),
        )
        .unwrap();
    }
}

#[test]
fn p2_04_12_13_independent_siwk_vectors() {
    for name in ["siwk-v1-ed25519", "siwk-v1-p256"] {
        let f = fixture(name);
        let body = f["request"]["body"].as_str().unwrap().as_bytes();
        let path = f["request"]["path"].as_str().unwrap();
        let did = f["did"].as_str().unwrap();
        let prepared = Prepared::new(path, body, did, "fixture-nonce", 1000, 1060).unwrap();
        assert_eq!(prepared.message, f["signatureBase"]);
        assert_eq!(prepared.signature_input, f["signatureInput"]);
        assert_eq!(prepared.content_digest, f["contentDigest"]);
        let signature = f["signature"].as_str().unwrap();
        let req = Request {
            method: "POST",
            path,
            body,
            content_digest: &prepared.content_digest,
            signature_input: &prepared.signature_input,
            signature,
            content_type: "application/json",
        };
        assert_eq!(verify(&req, &policy(1000)).unwrap().did, did);
        assert_eq!(verify(&req, &policy(1000)).unwrap().nonce, "fixture-nonce");
        let input = format!(
            "other=();tag=\"other\", {}",
            req.signature_input.replace("siwk=", "anything=")
        );
        let signature = signature.replace("siwk=", "anything=");
        let renamed = Request {
            signature_input: &input,
            signature: &signature,
            ..req
        };
        assert!(verify(&renamed, &policy(1000)).is_ok());
        let doubled = format!("{}, {}", input, req.signature_input);
        assert_eq!(
            verify(
                &Request {
                    signature_input: &doubled,
                    ..req
                },
                &policy(1000)
            )
            .err(),
            Some(Error::SignatureMissing)
        );
        assert_eq!(
            verify(
                &Request {
                    signature_input: "other=();tag=\"other\"",
                    ..req
                },
                &policy(1000)
            )
            .err(),
            Some(Error::SignatureMissing)
        );
    }
}

fn policy(now: i64) -> Policy<'static> {
    Policy {
        issuer: "https://login.example.org",
        request_type: "RegisterRequest",
        now,
        skew_seconds: 30,
    }
}

enum TestKey {
    Ed(SigningKey),
    Ec(p256::ecdsa::SigningKey),
}
impl TestKey {
    fn public(&self) -> PublicKey {
        match self {
            Self::Ed(k) => PublicKey::Ed25519(k.verifying_key()),
            Self::Ec(k) => PublicKey::P256(*k.verifying_key()),
        }
    }
    fn sign(&self, msg: &str) -> [u8; 64] {
        match self {
            Self::Ed(k) => k.sign(msg.as_bytes()).to_bytes(),
            Self::Ec(k) => {
                let s: p256::ecdsa::Signature = k.sign(msg.as_bytes());
                s.to_bytes().into()
            }
        }
    }
}

#[test]
fn p2_05_through_14_rejections_and_error_privacy() {
    for key in [
        TestKey::Ed(SigningKey::from_bytes(&[19; 32])),
        TestKey::Ec(p256::ecdsa::SigningKey::from_slice(&[23; 32]).unwrap()),
    ] {
        let public = key.public();
        let did = public.canonical_did();
        let path = "/register";
        let body = json!({"did":did,"type":"RegisterRequest","version":"1","audience":policy(1000).issuer});
        let encoded = body.to_string();
        let prep = Prepared::new(
            path,
            encoded.as_bytes(),
            &did,
            "sensitive-nonce",
            1000,
            1060,
        )
        .unwrap();
        let parameters = prep.signature_input.strip_prefix("siwk=").unwrap();
        let check = |parameters: &str, digest: &str, body: &[u8], now: i64| {
            let msg = request::base(
                [
                    ("@method", "POST"),
                    ("@path", path),
                    ("content-digest", digest),
                ],
                parameters,
            );
            let sig = prep.signature_header(&key.sign(&msg));
            verify(
                &Request {
                    method: "POST",
                    path,
                    content_type: "application/json",
                    content_digest: digest,
                    signature_input: &format!("label={parameters}"),
                    signature: &sig.replace("siwk=", "label="),
                    body,
                },
                &policy(now),
            )
            .err()
        };
        let original =
            |params: &str, now| check(params, &prep.content_digest, encoded.as_bytes(), now);
        assert_eq!(
            original(&parameters.replace("\"@path\"", "\"@authority\""), 1000),
            Some(Error::SignatureMissing)
        );
        let mut jwk: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(did.strip_prefix("did:jwk:").unwrap())
                .unwrap(),
        )
        .unwrap();
        jwk["kid"] = json!("alias");
        let alias = format!("did:jwk:{}", URL_SAFE_NO_PAD.encode(jwk.to_string()));
        assert_eq!(PublicKey::from_did(&alias).unwrap().canonical_did(), did);
        jwk["d"] = json!("private");
        let private = format!("did:jwk:{}", URL_SAFE_NO_PAD.encode(jwk.to_string()));
        assert!(PublicKey::from_did(&private).is_err());
        for alg in [
            "unknown",
            if public.algorithm() == "ed25519" {
                "ecdsa-p256-sha256"
            } else {
                "ed25519"
            },
        ] {
            assert_eq!(
                original(
                    &parameters.replace(
                        &format!("alg=\"{}\"", public.algorithm()),
                        &format!("alg=\"{alg}\"")
                    ),
                    1000
                ),
                Some(Error::AlgorithmMismatch)
            );
        }
        if let TestKey::Ec(k) = &key {
            let s: p256::ecdsa::Signature = k.sign(prep.message.as_bytes());
            assert_eq!(
                public.verify(prep.message.as_bytes(), s.to_der().as_bytes()),
                Err(Error::SignatureInvalid)
            );
        }
        for param in [
            ";created=1000",
            ";expires=1060",
            ";nonce=\"sensitive-nonce\"",
        ] {
            assert_eq!(
                original(&parameters.replace(param, ""), 1000),
                Some(Error::SignatureMissing)
            );
        }
        for (now, expected) in [
            (969, Some(Error::SignatureExpired)),
            (970, None),
            (1090, None),
            (1091, Some(Error::SignatureExpired)),
        ] {
            assert_eq!(original(parameters, now), expected);
        }
        assert_eq!(
            original(&parameters.replace("expires=1060", "expires=1061"), 1000),
            Some(Error::SignatureExpired)
        );
        for digest in ["", "sha-512=:AA==:", "sha-256=:AA==:"] {
            assert_eq!(
                check(parameters, digest, encoded.as_bytes(), 1000),
                Some(Error::DigestMismatch)
            );
        }
        for (name, value, error) in [
            (
                "audience",
                json!("https://other.example"),
                Error::AudienceMismatch,
            ),
            (
                "audience",
                json!({"audience":policy(1000).issuer}),
                Error::AudienceMismatch,
            ),
            ("did", json!(alias), Error::IdentityMismatch),
        ] {
            let mut modified = body.clone();
            modified[name] = value;
            let payload = modified.to_string();
            assert_eq!(
                check(
                    parameters,
                    &content_digest(payload.as_bytes()),
                    payload.as_bytes(),
                    1000
                ),
                Some(error)
            );
            assert!(!format!("{error:?} {}", error.code()).contains(&did));
        }
        let error = verify(
            &Request {
                method: "POST",
                path,
                content_type: "application/json",
                content_digest: &prep.content_digest,
                signature_input: &prep.signature_input,
                signature: &format!("siwk=:{}:", STANDARD.encode([0; 64])),
                body: encoded.as_bytes(),
            },
            &policy(1000),
        )
        .err();
        assert_eq!(error, Some(Error::SignatureInvalid));
    }
}
