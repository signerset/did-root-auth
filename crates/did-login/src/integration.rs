//! Fallback service contract (MVP §7.1). IDs below are opaque service values.
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Serialize, Deserialize, Clone, Debug, Eq, Hash, PartialEq)]
pub struct ServiceUser(pub String);
#[derive(Serialize, Deserialize, Clone, Debug, Eq, Hash, PartialEq)]
pub struct DeviceId(pub String);
#[derive(Serialize, Deserialize, Clone, Debug, Eq, Hash, PartialEq)]
pub struct SessionId(pub String);

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountState {
    Active,
    Locked,
    Deactivated,
}
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceError {
    Unavailable,
    Conflict,
    Missing,
    Denied,
    Unsupported,
}

/// Contains a bearer secret. Never include the value in diagnostics.
#[derive(Serialize, Deserialize)]
pub struct Credential {
    pub session: SessionId,
    pub device: DeviceId,
    pub token: String,
    pub expires_in: u32,
}

pub struct ExtensionRoute {
    pub path: &'static str,
    pub request_type: &'static str,
}

/// Retrying create with the same reserved name or device must address the
/// original object. Lookups must see effects even when the response was lost.
#[async_trait]
pub trait Integration: Send + Sync {
    fn rejects_locked_tokens(&self) -> bool;
    async fn find_user(&self, username: &str) -> Result<Option<ServiceUser>, ServiceError>;
    async fn create_user(&self, username: &str) -> Result<ServiceUser, ServiceError>;
    async fn user_state(&self, user: &ServiceUser) -> Result<AccountState, ServiceError>;
    async fn set_state(&self, user: &ServiceUser, state: AccountState) -> Result<(), ServiceError>;
    async fn find_session(
        &self,
        user: &ServiceUser,
        device: &DeviceId,
    ) -> Result<Option<SessionId>, ServiceError>;
    async fn create_session(
        &self,
        user: &ServiceUser,
        device: &DeviceId,
        ttl: u32,
    ) -> Result<Credential, ServiceError>;
    async fn regenerate(&self, session: &SessionId, ttl: u32) -> Result<Credential, ServiceError>;
    async fn revoke(&self, session: &SessionId) -> Result<(), ServiceError>;
    async fn remove_device(
        &self,
        user: &ServiceUser,
        device: &DeviceId,
    ) -> Result<(), ServiceError>;
    fn extension_routes(&self) -> &[ExtensionRoute] {
        &[]
    }
    fn discovery(&self, _base_url: &str) -> Option<Value> {
        None
    }
    async fn invoke(
        &self,
        _route: &ExtensionRoute,
        _user: &ServiceUser,
        _device: &DeviceId,
        _body: &Value,
    ) -> Result<Value, ServiceError> {
        Err(ServiceError::Unsupported)
    }
}
