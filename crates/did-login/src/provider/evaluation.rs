use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use did_sig::PublicKey;
use ed25519_dalek::Signer;
use p256::pkcs8::DecodePrivateKey;

enum ServiceKey {
    Ed25519(ed25519_dalek::SigningKey),
    P256(p256::ecdsa::SigningKey),
}

impl ServiceKey {
    fn from_pem(pem: &str) -> Result<Self, &'static str> {
        if let Ok(key) = ed25519_dalek::SigningKey::from_pkcs8_pem(pem) {
            return Ok(Self::Ed25519(key));
        }
        p256::ecdsa::SigningKey::from_pkcs8_pem(pem)
            .map(Self::P256)
            .map_err(|_| "evaluation requires an Ed25519 or P-256 PKCS#8 key")
    }

    fn public(&self) -> PublicKey {
        match self {
            Self::Ed25519(key) => PublicKey::Ed25519(key.verifying_key()),
            Self::P256(key) => PublicKey::P256(*key.verifying_key()),
        }
    }

    fn sign(&self, bytes: &[u8]) -> [u8; 64] {
        match self {
            Self::Ed25519(key) => key.sign(bytes).to_bytes(),
            Self::P256(key) => {
                let sig: p256::ecdsa::Signature = key.sign(bytes);
                sig.to_bytes().into()
            }
        }
    }
}

pub(super) struct Evaluator {
    pub(super) endpoint: Url,
    pub(super) signup_capacity: tokio::sync::Semaphore,
    key: ServiceKey,
    http: reqwest::Client,
}

impl Evaluator {
    pub(super) fn from_environment() -> Result<Self, &'static str> {
        let raw = env::var("DID_LOGIN_EVALUATION_URL").map_err(|_| "evaluation URL required")?;
        let endpoint = Url::parse(&raw).map_err(|_| "invalid evaluation URL")?;
        if endpoint.scheme() != "https"
            || endpoint.as_str() != raw
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.fragment().is_some()
        {
            return Err("evaluation requires an exact HTTPS target");
        }
        let path = env::var_os("DID_LOGIN_EVALUATION_KEY_FILE")
            .ok_or("evaluation signing key file required")?;
        let key = ServiceKey::from_pem(
            &fs::read_to_string(path).map_err(|_| "cannot read evaluation key")?,
        )?;
        let mut http = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5));
        if let Some(path) = env::var_os("DID_LOGIN_EVALUATION_CA_FILE") {
            let pem = fs::read(path).map_err(|_| "cannot read evaluation CA")?;
            http = http.tls_certs_merge([
                reqwest::Certificate::from_pem(&pem).map_err(|_| "invalid evaluation CA")?
            ]);
        }
        Ok(Self {
            endpoint,
            signup_capacity: tokio::sync::Semaphore::new(8),
            key,
            http: http
                .build()
                .map_err(|_| "cannot configure evaluation transport")?,
        })
    }

    pub(super) async fn evaluate(&self, issuer: &str, did: &str) -> Result<(), Error> {
        let body = json!({"subject":{"type":"did","id":did},"action":{"name":"signup"},
            "resource":{"type":"siwk-provider","id":issuer}})
        .to_string();
        let digest = did_sig::content_digest(body.as_bytes());
        let public = self.key.public();
        let created = now();
        let params = format!(
            r#"("@method" "@target-uri" "content-digest");created={created};expires={};keyid="{}";tag="authzen-evaluation-v1";alg="{}""#,
            created + 60,
            public.canonical_did(),
            public.algorithm()
        );
        let base = format!(
            "\"@method\": POST\n\"@target-uri\": {}\n\"content-digest\": {digest}\n\"@signature-params\": {params}",
            self.endpoint
        );
        let signature = STANDARD.encode(self.key.sign(base.as_bytes()));
        let mut res = self
            .http
            .post(self.endpoint.clone())
            .header("content-type", "application/json")
            .header("content-digest", digest)
            .header("signature-input", format!("authzen={params}"))
            .header("signature", format!("authzen=:{signature}:"))
            .body(body)
            .send()
            .await
            .map_err(|_| Error::UpstreamUnavailable)?;
        if res.status() != StatusCode::OK {
            return Err(Error::UpstreamUnavailable);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = res.chunk().await.map_err(|_| Error::UpstreamUnavailable)? {
            if bytes.len().saturating_add(chunk.len()) > 16 * 1024 {
                return Err(Error::UpstreamUnavailable);
            }
            bytes.extend_from_slice(&chunk);
        }
        decision(&bytes)
    }
}

fn decision(bytes: &[u8]) -> Result<(), Error> {
    let object = did_sig::object(bytes).map_err(|_| Error::UpstreamUnavailable)?;
    match object.get("decision").and_then(Value::as_bool) {
        Some(true) => Ok(()),
        Some(false) => Err(Error::AdmissionRequired),
        None => Err(Error::UpstreamUnavailable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn b1_02_only_one_boolean_decision_is_authoritative() {
        assert!(decision(br#"{"decision":true}"#).is_ok());
        assert!(matches!(
            decision(br#"{"decision":false}"#),
            Err(Error::AdmissionRequired)
        ));
        for invalid in [
            r#"{"decision":false,"decision":true}"#,
            r#"{"decision":"true"}"#,
            "{}",
            "true",
            "[true]",
        ] {
            assert!(matches!(
                decision(invalid.as_bytes()),
                Err(Error::UpstreamUnavailable)
            ));
        }
    }
}
