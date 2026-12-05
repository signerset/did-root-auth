//! Private stdin/stdout test driver for exercising the public native client API in independent processes.
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use did_login_client::*;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Read},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

struct Software {
    private: Value,
    marker: Option<PathBuf>,
}
#[async_trait]
impl Signer for Software {
    fn public_jwk(&self) -> Result<Value, SignerError> {
        let mut key = self.private.clone();
        key.as_object_mut()
            .ok_or(SignerError::Misconfigured)?
            .remove("d");
        Ok(key)
    }
    async fn sign(&self, bytes: &[u8]) -> Result<PlatformSignature, SignerError> {
        if let Some(path) = &self.marker {
            fs::write(path, "signer entered").map_err(|_| SignerError::Failed)?;
            tokio::time::sleep(Duration::from_secs(120)).await;
        }
        let secret = URL_SAFE_NO_PAD
            .decode(
                self.private["d"]
                    .as_str()
                    .ok_or(SignerError::Misconfigured)?,
            )
            .map_err(|_| SignerError::Misconfigured)?;
        match self.private["crv"].as_str() {
            Some("Ed25519") => {
                let key = SigningKey::from_bytes(
                    &secret.try_into().map_err(|_| SignerError::Misconfigured)?,
                );
                Ok(PlatformSignature::Raw(key.sign(bytes).to_bytes()))
            }
            Some("P-256") => {
                let key = p256::ecdsa::SigningKey::from_slice(&secret)
                    .map_err(|_| SignerError::Misconfigured)?;
                let sig: p256::ecdsa::Signature = key.sign(bytes);
                Ok(PlatformSignature::P256Der(sig.to_der().to_bytes().to_vec()))
            }
            _ => Err(SignerError::Misconfigured),
        }
    }
}
async fn run(v: Value) -> Result<Value, Error> {
    let s = |key: &str| v[key].as_str().ok_or(Error::InvalidConfiguration);
    let mut transport = Transport::default();
    transport.add_ca(&fs::read(s("ca")?).map_err(|_| Error::InvalidConfiguration)?)?;
    if let Some(hosts) = v["resolve"].as_object() {
        for (name, address) in hosts {
            transport.resolve(
                name.clone(),
                address
                    .as_str()
                    .ok_or(Error::InvalidConfiguration)?
                    .parse()
                    .map_err(|_| Error::InvalidConfiguration)?,
            );
        }
    }
    let signer = Arc::new(Software {
        private: v["key"].clone(),
        marker: v["marker"].as_str().map(PathBuf::from),
    });
    let device = DeviceClient::discover(s("base")?, signer, transport).await?;
    let account = v["account"].as_str().unwrap_or(device.did());
    match s("op")? {
        "register" => {
            device
                .register(v["name"].as_str(), None, v.get("admission").cloned())
                .await
        }
        "authorize" => {
            device
                .authorize_key(account, v["new_did"].as_str(), None)
                .await
        }
        "enroll" => device.enroll(account, s("code")?).await,
        "extension" => {
            device
                .extension(account, "InspectDeviceRequest", json!({}))
                .await
        }
        "direct" => Ok(json!({"token":device.direct_token(account,s("client_id")?).await?})),
        "session" => {
            let store = SessionStore::open(s("store")?)?;
            let session = store
                .current(
                    &device,
                    account,
                    v["rejected"].as_i64(),
                    v["margin"].as_u64().unwrap_or(5) as u32,
                )
                .await?;
            Ok(
                json!({"generation":session.generation,"session":session.session,"expires_at":session.expires_at}),
            )
        }
        "signin" => {
            let mode = if v["mode"] == "fragment" {
                ResponseMode::Fragment
            } else {
                ResponseMode::Query
            };
            let callback = Callback::new(s("callback")?, s("state")?, mode)?;
            Ok(json!(
                device
                    .sign_in(account, s("start")?, s("client_id")?, &callback)
                    .await?
                    .parameters
            ))
        }
        _ => Err(Error::InvalidConfiguration),
    }
}
#[tokio::main]
async fn main() {
    let mut input = String::new();
    io::stdin()
        .take(256 * 1024)
        .read_to_string(&mut input)
        .unwrap();
    match run(serde_json::from_str(&input).expect("test request")).await {
        Ok(result) => println!("{result}"),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}
