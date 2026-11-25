use async_trait::async_trait;
use did_login::integration::*;
use integration_conformance::Observe;
use rand::{RngCore, rngs::OsRng};
use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Defect {
    #[default]
    None,
    NonIdempotent,
    MissAccount,
    MissSession,
    KeepOldToken,
    KeepDevice,
    IgnoreLock,
}

struct Session {
    user: ServiceUser,
    device: DeviceId,
    token: String,
    until: Instant,
}

#[derive(Default)]
struct State {
    users: HashMap<String, ServiceUser>,
    status: HashMap<ServiceUser, AccountState>,
    sessions: HashMap<SessionId, Session>,
    devices: HashSet<(ServiceUser, DeviceId)>,
    stale: HashSet<String>,
    fail_before: bool,
    lose_after: bool,
    lookup_delay: Option<Duration>,
    lose_session_response: bool,
}

#[derive(Default)]
pub struct Service {
    state: Mutex<State>,
    defect: Defect,
}

fn random_id() -> String {
    let mut value = [0; 32];
    OsRng.fill_bytes(&mut value);
    value.iter().map(|b| format!("{b:02x}")).collect()
}

impl Service {
    pub fn lose_next_session_response(&self) {
        self.state.lock().unwrap().lose_session_response = true;
    }
    pub fn delay_next_lookup(&self, delay: Duration) {
        self.state.lock().unwrap().lookup_delay = Some(delay);
    }
    pub fn with_defect(defect: Defect) -> Self {
        Self {
            defect,
            ..Self::default()
        }
    }
    /// Model an unavailable upstream or a committed write whose caller crashed.
    pub fn fail_next_write(&self, after_commit: bool) {
        let mut state = self.state.lock().unwrap();
        if after_commit {
            state.lose_after = true;
        } else {
            state.fail_before = true;
        }
    }
    fn write<T>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T, ServiceError>,
    ) -> Result<T, ServiceError> {
        let mut s = self.state.lock().unwrap();
        if std::mem::take(&mut s.fail_before) {
            return Err(ServiceError::Unavailable);
        }
        let result = f(&mut s)?;
        if std::mem::take(&mut s.lose_after) {
            return Err(ServiceError::Unavailable);
        }
        Ok(result)
    }
    fn active(&self, state: &State, user: &ServiceUser) -> Result<(), ServiceError> {
        let status = state.status.get(user).ok_or(ServiceError::Missing)?;
        if *status == AccountState::Active || self.defect == Defect::IgnoreLock {
            Ok(())
        } else {
            Err(ServiceError::Denied)
        }
    }
}

fn credential(id: &SessionId, session: &Session, ttl: u32) -> Credential {
    Credential {
        session: id.clone(),
        device: session.device.clone(),
        token: session.token.clone(),
        expires_in: ttl,
    }
}

#[async_trait]
impl Integration for Service {
    fn rejects_locked_tokens(&self) -> bool {
        true
    }
    async fn find_user(&self, name: &str) -> Result<Option<ServiceUser>, ServiceError> {
        let delay = self.state.lock().unwrap().lookup_delay.take();
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        if self.defect == Defect::MissAccount {
            return Ok(None);
        }
        Ok(self.state.lock().unwrap().users.get(name).cloned())
    }
    async fn create_user(&self, name: &str) -> Result<ServiceUser, ServiceError> {
        self.write(|s| {
            let id = s
                .users
                .entry(name.into())
                .or_insert_with(|| ServiceUser(random_id()));
            if self.defect == Defect::NonIdempotent {
                *id = ServiceUser(random_id());
            }
            s.status.entry(id.clone()).or_insert(AccountState::Active);
            Ok(id.clone())
        })
    }
    async fn user_state(&self, user: &ServiceUser) -> Result<AccountState, ServiceError> {
        self.state
            .lock()
            .unwrap()
            .status
            .get(user)
            .copied()
            .ok_or(ServiceError::Missing)
    }
    async fn set_state(&self, user: &ServiceUser, state: AccountState) -> Result<(), ServiceError> {
        self.write(|s| {
            *s.status.get_mut(user).ok_or(ServiceError::Missing)? = state;
            Ok(())
        })
    }
    async fn find_session(
        &self,
        user: &ServiceUser,
        device: &DeviceId,
    ) -> Result<Option<SessionId>, ServiceError> {
        if self.defect == Defect::MissSession {
            return Ok(None);
        }
        Ok(self
            .state
            .lock()
            .unwrap()
            .sessions
            .iter()
            .find(|(_, v)| v.user == *user && v.device == *device)
            .map(|(id, _)| id.clone()))
    }
    async fn create_session(
        &self,
        user: &ServiceUser,
        device: &DeviceId,
        ttl: u32,
    ) -> Result<Credential, ServiceError> {
        {
            let mut state = self.state.lock().unwrap();
            if std::mem::take(&mut state.lose_session_response) {
                state.lose_after = true;
            }
        }
        self.write(|s| {
            self.active(s, user)?;
            let now = Instant::now();
            if let Some((id, existing)) = s
                .sessions
                .iter()
                .find(|(_, v)| v.user == *user && v.device == *device)
            {
                let remaining = existing.until.saturating_duration_since(now).as_secs() as u32;
                return Ok(credential(id, existing, remaining));
            }
            let id = SessionId(random_id());
            let session = Session {
                user: user.clone(),
                device: device.clone(),
                token: random_id(),
                until: now + Duration::from_secs(ttl.into()),
            };
            let creds = credential(&id, &session, ttl);
            s.devices.insert((user.clone(), device.clone()));
            s.sessions.insert(id, session);
            Ok(creds)
        })
    }
    async fn regenerate(&self, id: &SessionId, ttl: u32) -> Result<Credential, ServiceError> {
        self.write(|s| {
            let session = s.sessions.get(id).ok_or(ServiceError::Missing)?;
            self.active(s, &session.user)?;
            let session = s.sessions.get_mut(id).unwrap();
            if self.defect == Defect::KeepOldToken {
                s.stale.insert(session.token.clone());
            }
            session.token = random_id();
            session.until = Instant::now() + Duration::from_secs(ttl.into());
            Ok(credential(id, session, ttl))
        })
    }
    async fn revoke(&self, id: &SessionId) -> Result<(), ServiceError> {
        self.write(|s| {
            s.sessions.remove(id);
            Ok(())
        })
    }
    async fn remove_device(
        &self,
        user: &ServiceUser,
        device: &DeviceId,
    ) -> Result<(), ServiceError> {
        self.write(|s| {
            if self.defect != Defect::KeepDevice {
                s.devices.remove(&(user.clone(), device.clone()));
            }
            Ok(())
        })
    }
}

#[async_trait]
impl Observe for Service {
    async fn accepts(&self, token: &str) -> Result<bool, ServiceError> {
        let s = self.state.lock().unwrap();
        Ok(s.stale.contains(token)
            || s.sessions.values().any(|v| {
                v.token == token && v.until > Instant::now() && self.active(&s, &v.user).is_ok()
            }))
    }
    async fn device_exists(
        &self,
        user: &ServiceUser,
        device: &DeviceId,
    ) -> Result<bool, ServiceError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .devices
            .contains(&(user.clone(), device.clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn p1_03_all_properties_and_lost_responses() {
        let service = Service::default();
        integration_conformance::check(&service, "account", &DeviceId("device".into()))
            .await
            .unwrap();
        service.fail_next_write(false);
        assert_eq!(
            service.create_user("lost").await,
            Err(ServiceError::Unavailable)
        );
        assert!(service.find_user("lost").await.unwrap().is_none());
        service.fail_next_write(true);
        assert_eq!(
            service.create_user("lost").await,
            Err(ServiceError::Unavailable)
        );
        let user = service.find_user("lost").await.unwrap().unwrap();
        let device = DeviceId("lost".into());
        service.fail_next_write(true);
        assert!(matches!(
            service.create_session(&user, &device, 20).await,
            Err(ServiceError::Unavailable)
        ));
        let session = service.find_session(&user, &device).await.unwrap().unwrap();
        assert_eq!(
            service
                .create_session(&user, &device, 20)
                .await
                .unwrap()
                .session,
            session
        );
    }
    #[tokio::test]
    async fn p1_04_broken_implementations_are_detected() {
        use Defect::*;
        for (defect, expected) in [
            (NonIdempotent, "repeat account creation"),
            (MissAccount, "account lookup after lost response"),
            (MissSession, "session lookup after lost response"),
            (KeepOldToken, "regeneration and old credential rejection"),
            (KeepDevice, "revocation and device removal"),
            (IgnoreLock, "lock enforcement"),
        ] {
            let err = integration_conformance::check(
                &Service::with_defect(defect),
                "name",
                &DeviceId("d".into()),
            )
            .await
            .unwrap_err();
            assert_eq!(err, expected);
        }
    }
}
