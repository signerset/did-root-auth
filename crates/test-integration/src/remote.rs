//! Private protocol between the disposable integration and its separate service process.
use crate::Service;
use async_trait::async_trait;
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use did_login::integration::*;
use integration_conformance::Observe;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Call {
    FindUser(String),
    CreateUser(String),
    State(ServiceUser),
    SetState(ServiceUser, AccountState),
    FindSession(ServiceUser, DeviceId),
    CreateSession(ServiceUser, DeviceId, u32),
    Regenerate(SessionId, u32),
    Revoke(SessionId),
    RemoveDevice(ServiceUser, DeviceId),
    Inspect(ServiceUser, DeviceId),
}
struct Peer {
    inspections: std::sync::atomic::AtomicU64,
    service: Service,
    verifier: String,
}
pub fn peer(verifier: String) -> Router {
    Router::new()
        .route("/health", get(|| async { "ready" }))
        .route("/rpc", post(dispatch))
        .route("/fixture/observe", post(observe))
        .with_state(Arc::new(Peer {
            inspections: Default::default(),
            service: Service::default(),
            verifier,
        }))
}
async fn dispatch(
    State(peer): State<Arc<Peer>>,
    headers: HeaderMap,
    Json(call): Json<Call>,
) -> Result<Json<Result<Value, ServiceError>>, StatusCode> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if format!("{:x}", Sha256::digest(token.as_bytes())) != peer.verifier {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let s = &peer.service;
    let result = match call {
        Call::FindUser(n) => s.find_user(&n).await.map(|v| json!(v)),
        Call::CreateUser(n) => s.create_user(&n).await.map(|v| json!(v)),
        Call::State(u) => s.user_state(&u).await.map(|v| json!(v)),
        Call::SetState(u, state) => s.set_state(&u, state).await.map(|_| Value::Null),
        Call::FindSession(u, d) => s.find_session(&u, &d).await.map(|v| json!(v)),
        Call::CreateSession(u, d, ttl) => s.create_session(&u, &d, ttl).await.map(|v| json!(v)),
        Call::Regenerate(id, ttl) => s.regenerate(&id, ttl).await.map(|v| json!(v)),
        Call::Revoke(id) => s.revoke(&id).await.map(|_| Value::Null),
        Call::RemoveDevice(u, d) => s.remove_device(&u, &d).await.map(|_| Value::Null),
        Call::Inspect(u, d) => {
            peer.inspections
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            s.device_exists(&u, &d).await.map(|v| json!({"exists":v}))
        }
    };
    Ok(Json(result))
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Control {
    InspectionCount,
    LoseSessionResponse,
    Accepts(String),
    LoseNextWrite(bool),
    DelayNextLookup(u64),
    DeviceExists(ServiceUser, DeviceId),
}
async fn observe(State(peer): State<Arc<Peer>>, Json(control): Json<Control>) -> Json<Value> {
    let s = &peer.service;
    Json(match control {
        Control::InspectionCount => {
            json!(peer.inspections.load(std::sync::atomic::Ordering::Relaxed))
        }
        Control::LoseSessionResponse => {
            s.lose_next_session_response();
            Value::Null
        }
        Control::Accepts(token) => json!(s.accepts(&token).await.unwrap_or(false)),
        Control::LoseNextWrite(after) => {
            s.fail_next_write(after);
            Value::Null
        }
        Control::DelayNextLookup(ms) => {
            s.delay_next_lookup(Duration::from_millis(ms.min(5000)));
            Value::Null
        }
        Control::DeviceExists(u, d) => json!(s.device_exists(&u, &d).await.unwrap_or(false)),
    })
}
pub struct Remote {
    endpoint: String,
    token: String,
    client: reqwest::Client,
    enforces_lock: bool,
}
impl Remote {
    pub fn new(endpoint: String, token: String) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            endpoint,
            token,
            client,
            enforces_lock: std::env::var("TEST_DECLINE_LOCK_CONTRACT").as_deref() != Ok("1"),
        })
    }
    async fn call<T: DeserializeOwned>(&self, op: Call) -> Result<T, ServiceError> {
        let response = self
            .client
            .post(&self.endpoint)
            .bearer_auth(&self.token)
            .json(&op)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|_| ServiceError::Unavailable)?;
        response
            .json::<Result<T, ServiceError>>()
            .await
            .map_err(|_| ServiceError::Unavailable)?
    }
}
#[async_trait]
impl Integration for Remote {
    fn rejects_locked_tokens(&self) -> bool {
        self.enforces_lock
    }
    async fn find_user(&self, name: &str) -> Result<Option<ServiceUser>, ServiceError> {
        self.call(Call::FindUser(name.into())).await
    }
    async fn create_user(&self, name: &str) -> Result<ServiceUser, ServiceError> {
        self.call(Call::CreateUser(name.into())).await
    }
    async fn user_state(&self, u: &ServiceUser) -> Result<AccountState, ServiceError> {
        self.call(Call::State(u.clone())).await
    }
    async fn set_state(&self, u: &ServiceUser, state: AccountState) -> Result<(), ServiceError> {
        self.call(Call::SetState(u.clone(), state)).await
    }
    async fn find_session(
        &self,
        u: &ServiceUser,
        d: &DeviceId,
    ) -> Result<Option<SessionId>, ServiceError> {
        self.call(Call::FindSession(u.clone(), d.clone())).await
    }
    async fn create_session(
        &self,
        u: &ServiceUser,
        d: &DeviceId,
        ttl: u32,
    ) -> Result<Credential, ServiceError> {
        self.call(Call::CreateSession(u.clone(), d.clone(), ttl))
            .await
    }
    async fn regenerate(&self, s: &SessionId, ttl: u32) -> Result<Credential, ServiceError> {
        self.call(Call::Regenerate(s.clone(), ttl)).await
    }
    async fn revoke(&self, s: &SessionId) -> Result<(), ServiceError> {
        self.call(Call::Revoke(s.clone())).await
    }
    async fn remove_device(&self, u: &ServiceUser, d: &DeviceId) -> Result<(), ServiceError> {
        self.call(Call::RemoveDevice(u.clone(), d.clone())).await
    }
    fn discovery(&self, base_url: &str) -> Option<Value> {
        Some(json!({"test_integration":{"base_url":base_url}}))
    }
    fn extension_routes(&self) -> &[ExtensionRoute] {
        &[ExtensionRoute {
            path: "/did-root-auth/v1/inspect-device",
            request_type: "InspectDeviceRequest",
        }]
    }
    async fn invoke(
        &self,
        route: &ExtensionRoute,
        u: &ServiceUser,
        d: &DeviceId,
        _: &Value,
    ) -> Result<Value, ServiceError> {
        if route.request_type != "InspectDeviceRequest" {
            return Err(ServiceError::Unsupported);
        }
        self.call(Call::Inspect(u.clone(), d.clone())).await
    }
}
