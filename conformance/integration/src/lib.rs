//! Run against a fresh synthetic user on the integration's own service.
use async_trait::async_trait;
use did_login::integration::*;
use std::time::{Duration, Instant};

#[async_trait]
pub trait Observe: Integration {
    /// Exercise the actual service with this credential.
    async fn accepts(&self, token: &str) -> Result<bool, ServiceError>;
    async fn device_exists(
        &self,
        user: &ServiceUser,
        device: &DeviceId,
    ) -> Result<bool, ServiceError>;
}

/// Returns the first violated property by name; transport errors cannot
/// masquerade as expected credential rejection.
pub async fn check(service: &impl Observe, name: &str, device: &DeviceId) -> Result<(), String> {
    check_with_propagation(service, name, device, Duration::ZERO).await
}

/// Require rejection while the old credential is still within its 300-second lifetime.
/// Probe continuously through the documented service cache interval.
pub async fn check_with_propagation(
    service: &impl Observe,
    name: &str,
    device: &DeviceId,
    bound: Duration,
) -> Result<(), String> {
    if bound >= Duration::from_secs(250) {
        return Err("test lifetime must exceed the propagation bound".into());
    }
    async fn rejected(
        service: &impl Observe,
        token: &str,
        bound: Duration,
    ) -> Result<bool, ServiceError> {
        let started = Instant::now();
        loop {
            if !service.accepts(token).await? {
                return Ok(true);
            }
            if started.elapsed() >= bound {
                return Ok(false);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    async fn properties(
        service: &impl Observe,
        name: &str,
        device: &DeviceId,
        bound: Duration,
    ) -> Result<Option<&'static str>, ServiceError> {
        if service.find_user(name).await?.is_some() {
            return Ok(Some("fixture user already exists"));
        }
        let user = service.create_user(name).await?;
        if service.find_user(name).await? != Some(user.clone()) {
            return Ok(Some("account lookup after lost response"));
        }
        if service.create_user(name).await? != user {
            return Ok(Some("repeat account creation"));
        }
        let cred = service.create_session(&user, device, 300).await?;
        if service.find_session(&user, device).await? != Some(cred.session.clone()) {
            return Ok(Some("session lookup after lost response"));
        }
        let repeated = service.create_session(&user, device, 300).await?;
        if repeated.session != cred.session
            || repeated.device != *device
            || !service.accepts(&repeated.token).await?
        {
            return Ok(Some("repeat session creation"));
        }
        let current = service.regenerate(&cred.session, 300).await?;
        if current.device != *device
            || current.session != cred.session
            || !service.accepts(&current.token).await?
            || !rejected(service, &repeated.token, bound).await?
        {
            return Ok(Some("regeneration and old credential rejection"));
        }
        for state in [AccountState::Locked, AccountState::Active] {
            for _ in 0..2 {
                service.set_state(&user, state).await?;
            }
            if service.user_state(&user).await? != state {
                return Ok(Some("account state transition"));
            }
            if state == AccountState::Locked
                && service.rejects_locked_tokens()
                && (service.accepts(&current.token).await?
                    || !matches!(
                        service.regenerate(&cred.session, 300).await,
                        Err(ServiceError::Denied)
                    ))
            {
                return Ok(Some("lock enforcement"));
            }
        }
        let final_token = service.regenerate(&cred.session, 300).await?;
        if !service.accepts(&final_token.token).await? {
            return Ok(Some("credential before revocation"));
        }
        for _ in 0..2 {
            service.revoke(&cred.session).await?;
            service.remove_device(&user, device).await?;
        }
        if !rejected(service, &final_token.token, bound).await?
            || service.device_exists(&user, device).await?
            || service.find_session(&user, device).await?.is_some()
        {
            return Ok(Some("revocation and device removal"));
        }
        let fresh = service
            .create_session(&user, &DeviceId(format!("{}-new", device.0)), 300)
            .await?;
        for _ in 0..2 {
            service.set_state(&user, AccountState::Deactivated).await?;
        }
        if service.user_state(&user).await? != AccountState::Deactivated
            || (service.rejects_locked_tokens()
                && (service.accepts(&fresh.token).await?
                    || !matches!(
                        service.regenerate(&fresh.session, 300).await,
                        Err(ServiceError::Denied)
                    )))
        {
            return Ok(Some("deactivation"));
        }
        Ok(None)
    }
    match properties(service, name, device, bound).await {
        Ok(None) => Ok(()),
        Ok(Some(property)) => Err(property.into()),
        Err(e) => Err(format!("service error: {e:?}")),
    }
}
