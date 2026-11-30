//! Native SIWK client. Trust begins with the provider URL selected by the caller.
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use did_sig::{Prepared, PublicKey};
use rand::{RngCore, rngs::OsRng};
use reqwest::{Client, Response, redirect};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use url::Url;

mod redirects;
mod store;
pub use redirects::{Callback, ResponseMode, ServicePage, SignInResult, SignInStep};
pub use store::{SessionStore, StoredSession};
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidConfiguration,
    InvalidResponse,
    UntrustedDestination,
    Signature,
    Network,
    Database,
    BrowserRequired,
    RedirectLimit,
    CallbackMismatch,
    Provider(String),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
impl From<reqwest::Error> for Error {
    fn from(_: reqwest::Error) -> Self {
        Self::Network
    }
}
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Database
    }
}
pub enum PlatformSignature {
    Raw([u8; 64]),
    P256Der(Vec<u8>),
}
#[async_trait]
pub trait Signer: Send + Sync {
    fn public_jwk(&self) -> Result<Value, Error>;
    async fn sign(&self, message: &[u8]) -> Result<PlatformSignature, Error>;
}
#[derive(Default, Clone)]
pub struct Transport {
    roots: Vec<reqwest::Certificate>,
    hosts: HashMap<String, SocketAddr>,
}
impl Transport {
    pub fn add_ca(&mut self, pem: &[u8]) -> Result<(), Error> {
        self.roots
            .push(reqwest::Certificate::from_pem(pem).map_err(|_| Error::InvalidConfiguration)?);
        Ok(())
    }
    /// Used by private deployments with local name resolution. TLS still verifies the URL hostname.
    pub fn resolve(&mut self, host: String, address: SocketAddr) {
        self.hosts.insert(host, address);
    }
    /// Build a redirect-disabled HTTPS client using the same private trust configuration.
    pub fn https_client(&self) -> Result<Client, Error> {
        self.client(false)
    }
    fn client(&self, cookies: bool) -> Result<Client, Error> {
        let mut builder = Client::builder()
            .https_only(true)
            .redirect(redirect::Policy::none())
            .cookie_store(cookies)
            .timeout(Duration::from_secs(15));
        for (host, address) in &self.hosts {
            builder = builder.resolve(host, *address);
        }
        Ok(builder.tls_certs_merge(self.roots.clone()).build()?)
    }
}
fn https(raw: &str) -> Result<Url, Error> {
    let u = Url::parse(raw).map_err(|_| Error::UntrustedDestination)?;
    if u.scheme() != "https"
        || u.host().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return Err(Error::UntrustedDestination);
    }
    Ok(u)
}
fn time() -> Result<i64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|_| Error::InvalidConfiguration)
}
fn random() -> Result<String, Error> {
    let mut b = [0; 32];
    OsRng.try_fill_bytes(&mut b).map_err(|_| Error::Signature)?;
    Ok(URL_SAFE_NO_PAD.encode(b))
}
async fn document(mut response: Response) -> Result<Value, Error> {
    let status = response.status();
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len().saturating_add(chunk.len()) > 256 * 1024 {
            return Err(Error::InvalidResponse);
        }
        bytes.extend_from_slice(&chunk);
    }
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| Error::InvalidResponse)?;
    if !status.is_success() {
        let code = v["error"]
            .as_str()
            .filter(|c| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
            .unwrap_or("unknown");
        return Err(Error::Provider(code.to_owned()));
    }
    if !v.is_object() {
        return Err(Error::InvalidResponse);
    }
    Ok(v)
}
pub struct DeviceClient {
    base: Url,
    issuer: String,
    signer: Arc<dyn Signer>,
    key: PublicKey,
    did: String,
    metadata: Value,
    transport: Transport,
    http: Client,
}
impl DeviceClient {
    pub async fn discover(
        base: &str,
        signer: Arc<dyn Signer>,
        transport: Transport,
    ) -> Result<Self, Error> {
        let base = https(base)?;
        if base.query().is_some() || base.fragment().is_some() {
            return Err(Error::InvalidConfiguration);
        }
        let issuer = base.origin().ascii_serialization();
        let http = transport.client(false)?;
        let metadata = document(
            http.get(format!("{issuer}/.well-known/openid-configuration"))
                .send()
                .await?,
        )
        .await?;
        if metadata["issuer"].as_str() != Some(&issuer)
            || !metadata["siwk_versions_supported"]
                .as_array()
                .is_some_and(|a| a.contains(&json!("1")))
        {
            return Err(Error::UntrustedDestination);
        }
        let supplied = signer.public_jwk()?;
        let key = PublicKey::from_did(&format!(
            "did:jwk:{}",
            URL_SAFE_NO_PAD.encode(supplied.to_string())
        ))
        .map_err(|_| Error::Signature)?;
        let did = key.canonical_did();
        let device = Self {
            base,
            issuer,
            signer,
            key,
            did,
            metadata,
            transport,
            http,
        };
        for required in [
            "siwk_register_endpoint",
            "siwk_key_authorization_endpoint",
            "siwk_key_enrollment_endpoint",
            "siwk_key_removal_endpoint",
            "siwk_authorize_endpoint",
            "authorization_endpoint",
        ] {
            device.endpoint(required)?;
        }
        Ok(device)
    }
    pub fn did(&self) -> &str {
        &self.did
    }
    pub fn base_url(&self) -> &Url {
        &self.base
    }
    fn trusted(&self, raw: &str) -> Result<Url, Error> {
        let u = https(raw)?;
        if u.origin() != self.base.origin() || u.query().is_some() || u.fragment().is_some() {
            return Err(Error::UntrustedDestination);
        }
        Ok(u)
    }
    fn endpoint(&self, name: &str) -> Result<Url, Error> {
        self.trusted(
            self.metadata[name]
                .as_str()
                .ok_or(Error::InvalidConfiguration)?,
        )
    }
    async fn signed(
        &self,
        http: &Client,
        url: Url,
        kind: &str,
        account: Option<&str>,
        fields: Value,
    ) -> Result<Value, Error> {
        let mut body = fields
            .as_object()
            .cloned()
            .ok_or(Error::InvalidConfiguration)?;
        if ["version", "type", "audience", "did", "account_id"]
            .iter()
            .any(|k| body.contains_key(*k))
        {
            return Err(Error::InvalidConfiguration);
        }
        for (k, v) in [
            ("version", "1"),
            ("type", kind),
            ("audience", &self.issuer),
            ("did", &self.did),
        ] {
            body.insert(k.into(), json!(v));
        }
        if let Some(account) = account {
            body.insert("account_id".into(), json!(account));
        }
        let bytes = serde_json::to_vec(&body).map_err(|_| Error::InvalidConfiguration)?;
        let created = time()?;
        let prepared = Prepared::new(
            url.path(),
            &bytes,
            &self.did,
            &random()?,
            created,
            created + 60,
        )
        .map_err(|_| Error::Signature)?;
        let message = prepared.message.as_bytes();
        let raw = match self.signer.sign(message).await? {
            PlatformSignature::Raw(s) => s,
            PlatformSignature::P256Der(data) if matches!(self.key, PublicKey::P256(_)) => {
                p256::ecdsa::Signature::from_der(&data)
                    .map_err(|_| Error::Signature)?
                    .to_bytes()
                    .into()
            }
            _ => return Err(Error::Signature),
        };
        self.key
            .verify(message, &raw)
            .map_err(|_| Error::Signature)?;
        let sig = prepared.signature_header(&raw);
        let res = http
            .post(url)
            .header("content-type", "application/json")
            .header("content-digest", prepared.content_digest)
            .header("signature-input", prepared.signature_input)
            .header("signature", sig)
            .body(bytes)
            .send()
            .await?;
        document(res).await
    }
    async fn operation(
        &self,
        route: &str,
        kind: &str,
        account: Option<&str>,
        fields: Value,
    ) -> Result<Value, Error> {
        self.signed(&self.http, self.endpoint(route)?, kind, account, fields)
            .await
    }
    pub async fn register(
        &self,
        username: Option<&str>,
        label: Option<&str>,
        admission: Option<Value>,
    ) -> Result<Value, Error> {
        let mut fields = json!({});
        if let Some(username) = username {
            fields["username"] = json!(username);
        }
        if let Some(label) = label {
            fields["device_display_name"] = json!(label);
        }
        if let Some(admission) = admission {
            fields["admission"] = admission;
        }
        self.operation("siwk_register_endpoint", "RegisterRequest", None, fields)
            .await
    }
    pub async fn login(&self, account: &str) -> Result<IntegrationSession, Error> {
        let v = self
            .operation(
                "did_root_auth_login_endpoint",
                "LoginRequest",
                Some(account),
                json!({}),
            )
            .await?;
        let s: IntegrationSession =
            serde_json::from_value(v).map_err(|_| Error::InvalidResponse)?;
        if s.account_id != account || s.access_token.is_empty() || s.expires_in == 0 {
            return Err(Error::InvalidResponse);
        }
        Ok(s)
    }
    pub async fn authorize_key(
        &self,
        account: &str,
        new_did: Option<&str>,
        label: Option<&str>,
    ) -> Result<Value, Error> {
        let mut fields = json!({});
        if let Some(d) = new_did {
            fields["new_did"] = json!(d);
        }
        if let Some(l) = label {
            fields["device_display_name"] = json!(l);
        }
        self.operation(
            "siwk_key_authorization_endpoint",
            "KeyAuthorizationRequest",
            Some(account),
            fields,
        )
        .await
    }
    pub async fn enroll(&self, account: &str, code: &str) -> Result<Value, Error> {
        self.operation(
            "siwk_key_enrollment_endpoint",
            "KeyEnrollmentRequest",
            Some(account),
            json!({"enrollment_code":code}),
        )
        .await
    }
    pub async fn remove_key(&self, account: &str, target: &str) -> Result<(), Error> {
        self.operation(
            "siwk_key_removal_endpoint",
            "KeyRemovalRequest",
            Some(account),
            json!({"remove_did":target}),
        )
        .await?;
        Ok(())
    }
    pub async fn direct_token(&self, account: &str, client_id: &str) -> Result<String, Error> {
        let data = self
            .operation(
                "siwk_token_endpoint",
                "TokenRequest",
                Some(account),
                json!({"client_id":client_id}),
            )
            .await?;
        if data["issued_token_type"] != "urn:ietf:params:oauth:token-type:id_token"
            || data["token_type"] != "N_A"
        {
            return Err(Error::InvalidResponse);
        }
        data["access_token"]
            .as_str()
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .ok_or(Error::InvalidResponse)
    }
    pub async fn extension(
        &self,
        account: &str,
        kind: &str,
        fields: Value,
    ) -> Result<Value, Error> {
        let entries = self.metadata["did_root_auth_integration_endpoints"]
            .as_array()
            .ok_or(Error::InvalidConfiguration)?;
        if [
            "AuthorizeRequest",
            "TokenRequest",
            "LoginRequest",
            "RegisterRequest",
            "KeyAuthorizationRequest",
            "KeyEnrollmentRequest",
            "KeyRemovalRequest",
        ]
        .contains(&kind)
        {
            return Err(Error::InvalidConfiguration);
        }
        let desc = entries
            .iter()
            .find(|e| e["type"] == kind)
            .ok_or(Error::InvalidConfiguration)?;
        let endpoint = self.trusted(desc["url"].as_str().ok_or(Error::InvalidResponse)?)?;
        self.signed(&self.http, endpoint, kind, Some(account), fields)
            .await
    }
}
/// A bearer credential. Intentional omission of Debug avoids logging the token.
#[derive(Serialize, Deserialize, Clone)]
pub struct IntegrationSession {
    pub account_id: String,
    pub user_id: String,
    pub device_id: String,
    pub access_token: String,
    pub expires_in: u32,
}
