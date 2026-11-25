//! The database owns reservations. Service requests carry only the durable username,
//! user, session and device identifiers allocated to that reservation.
use super::{Database, Error, Guard, Operation};
use crate::integration::{
    AccountState, Credential, DeviceId, Integration, ServiceError, ServiceUser, SessionId,
};
use std::{future::Future, time::Duration};
use tokio::time::timeout;

pub struct Backend<'a> {
    pub service: &'a dyn Integration,
    pub request_timeout: Duration,
    pub token_lifetime: u32,
}
impl Backend<'_> {
    pub(crate) async fn call<T>(
        &self,
        future: impl Future<Output = Result<T, ServiceError>>,
    ) -> Result<T, Error> {
        timeout(self.request_timeout, future)
            .await
            .map_err(|_| Error::UpstreamUnavailable)?
            .map_err(Error::from)
    }
    pub async fn available_username(&self, name: &str) -> Result<(), Error> {
        if self.call(self.service.find_user(name)).await?.is_some() {
            Err(Error::UsernameTaken)
        } else {
            Ok(())
        }
    }
}

impl Database {
    pub async fn stalled(&self, cutoff: i64, limit: i64) -> Result<Vec<(String, String)>, Error> {
        let client = self.connect().await?;
        Ok(client.query("SELECT e.did, o.operation_id::text FROM operations o JOIN enrollments e USING(enrollment_id)
            WHERE o.step NOT IN ('completed','abandoned') AND o.updated_at <= $1 ORDER BY o.updated_at,o.operation_id LIMIT $2",
            &[&cutoff,&limit]).await?.into_iter().map(|row|(row.get(0),row.get(1))).collect())
    }
}

impl Guard {
    pub async fn extension(
        &mut self,
        account: &str,
        backend: &Backend<'_>,
        route: &crate::integration::ExtensionRoute,
        body: &serde_json::Value,
        nonce: &super::Nonce<'_>,
    ) -> Result<serde_json::Value, Error> {
        let tx = self.client.transaction().await?;
        let row=tx.query_opt("SELECT a.state,a.service_user,e.device_id FROM accounts a JOIN enrollments e USING(account_id)
            WHERE e.account_id=$1 AND e.did=$2 AND e.state='active' AND a.integrated FOR SHARE OF a,e",&[&account,&self.did]).await?.ok_or(Error::KeyNotEnrolled)?;
        super::account_state(row.get(0))?;
        let user = ServiceUser(row.get::<_, Option<String>>(1).ok_or(Error::Conflict)?);
        let device = DeviceId(row.get::<_, Option<String>>(2).ok_or(Error::Conflict)?);
        if backend.call(backend.service.user_state(&user)).await? != AccountState::Active {
            return Err(Error::AccountLocked);
        }
        let mut client = self.database.connect().await?;
        let claim = client.transaction().await?;
        nonce.claim(&claim, &self.did).await?;
        claim.commit().await?;
        let result = backend
            .call(backend.service.invoke(route, &user, &device, body))
            .await?;
        tx.commit().await?;
        Ok(result)
    }
    async fn step(&mut self, op: &Operation, next: &str, now: i64) -> Result<(), Error> {
        let changed=self.client.execute("UPDATE operations SET step=$1,updated_at=$2 WHERE operation_id=$3::text::uuid AND step=$4",
            &[&next,&now,&op.id,&op.step]).await?;
        if changed == 1 {
            Ok(())
        } else {
            Err(Error::Conflict)
        }
    }

    async fn record_user(
        &mut self,
        op: &Operation,
        user: &ServiceUser,
        next: &str,
        now: i64,
    ) -> Result<(), Error> {
        let tx = self.client.transaction().await?;
        if tx.execute("UPDATE accounts SET service_user=$1 WHERE account_id=$2 AND (service_user IS NULL OR service_user=$1)",
            &[&user.0,&op.account_id]).await?!=1 {return Err(Error::Conflict);}
        tx.execute(
            "UPDATE operations SET step=$1,updated_at=$2 WHERE operation_id=$3::text::uuid",
            &[&next, &now, &op.id],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn record_session(
        &mut self,
        op: &Operation,
        session: &SessionId,
        next: &str,
        now: i64,
    ) -> Result<(), Error> {
        let tx = self.client.transaction().await?;
        if tx.execute("UPDATE enrollments SET service_session=$1 WHERE enrollment_id=$2::text::uuid AND (service_session IS NULL OR service_session=$1)",
            &[&session.0,&op.enrollment]).await?!=1 {return Err(Error::Conflict);}
        tx.execute(
            "UPDATE operations SET step=$1,updated_at=$2 WHERE operation_id=$3::text::uuid",
            &[&next, &now, &op.id],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Advance exactly one durable transition. With a lost response the step
    /// stays unchanged, so a fresh worker first looks up the original object.
    pub async fn advance_one(
        &mut self,
        id: &str,
        backend: &Backend<'_>,
        now: i64,
    ) -> Result<Operation, Error> {
        let op = self.operation(id).await?;
        let service = backend.service;
        match (op.kind.as_str(), op.step.as_str()) {
            (_, "completed") => return Ok(op),
            ("signup", "reserved") => {
                let name = op.username.as_deref().ok_or(Error::Conflict)?;
                let user = match backend.call(service.find_user(name)).await? {
                    Some(existing) => existing,
                    None => backend.call(service.create_user(name)).await?,
                };
                self.record_user(&op, &user, "account_created", now).await?;
            }
            ("signup", "account_created") | ("enroll", "reserved") => {
                let user = ServiceUser(op.service_user.clone().ok_or(Error::Conflict)?);
                let device = DeviceId(op.device.clone().ok_or(Error::Conflict)?);
                let session = match backend.call(service.find_session(&user, &device)).await? {
                    Some(existing) => existing,
                    None => {
                        let creds = backend
                            .call(service.create_session(&user, &device, backend.token_lifetime))
                            .await?;
                        if creds.device != device {
                            return Err(Error::Conflict);
                        }
                        creds.session
                    }
                };
                self.record_session(&op, &session, "session_created", now)
                    .await?;
            }
            ("signup" | "enroll", "session_created") => {
                let tx = self.client.transaction().await?;
                if op.kind == "signup" {
                    let row = tx
                        .query_one(
                            "SELECT admission_mode FROM accounts WHERE account_id=$1 FOR UPDATE",
                            &[&op.account_id],
                        )
                        .await?;
                    let state = if row.get::<_, &str>(0) == "approval" {
                        let user = ServiceUser(op.service_user.clone().ok_or(Error::Conflict)?);
                        backend
                            .call(service.set_state(&user, AccountState::Locked))
                            .await?;
                        "pending"
                    } else {
                        "active"
                    };
                    if tx
                        .execute(
                            "UPDATE accounts SET state=$2 WHERE account_id=$1 AND state='creating'",
                            &[&op.account_id, &state],
                        )
                        .await?
                        != 1
                    {
                        return Err(Error::Conflict);
                    }
                } else {
                    super::ensure_active(&tx, &op.account_id).await?;
                }
                tx.execute("UPDATE enrollments SET state='active' WHERE enrollment_id=$1::text::uuid AND state='adding'",&[&op.enrollment]).await?;
                tx.execute("UPDATE operations SET step='completed',updated_at=$2 WHERE operation_id=$1::text::uuid",&[&op.id,&now]).await?;
                tx.commit().await?;
            }
            ("remove", "revoking") => {
                let session = SessionId(op.session.clone().ok_or(Error::Conflict)?);
                backend.call(service.revoke(&session)).await?;
                self.step(&op, "session_revoked", now).await?;
            }
            ("remove", "session_revoked") => {
                let user = ServiceUser(op.service_user.clone().ok_or(Error::Conflict)?);
                let device = DeviceId(op.device.clone().ok_or(Error::Conflict)?);
                backend.call(service.remove_device(&user, &device)).await?;
                self.step(&op, "device_removed", now).await?;
            }
            ("remove", "device_removed") => {
                let tx = self.client.transaction().await?;
                tx.execute(
                    "UPDATE enrollments SET state='removed' WHERE enrollment_id=$1::text::uuid",
                    &[&op.enrollment],
                )
                .await?;
                tx.execute("UPDATE operations SET step='completed',updated_at=$2 WHERE operation_id=$1::text::uuid",&[&op.id,&now]).await?;
                tx.commit().await?;
            }
            _ => return Err(Error::Conflict),
        }
        self.operation(id).await
    }

    pub async fn finish(
        &mut self,
        id: &str,
        backend: &Backend<'_>,
        now: i64,
    ) -> Result<Operation, Error> {
        loop {
            let op = self.advance_one(id, backend, now).await?;
            if op.step == "completed" {
                return Ok(op);
            }
        }
    }

    /// Check the current account and enrollment while holding row locks through
    /// regeneration. Issuance always reads current state, including on retries.
    pub async fn regenerate(
        &mut self,
        account: &str,
        backend: &Backend<'_>,
    ) -> Result<Credential, Error> {
        self.renew(account, backend, None).await
    }

    pub async fn renew(
        &mut self,
        account: &str,
        backend: &Backend<'_>,
        nonce: Option<&super::Nonce<'_>>,
    ) -> Result<Credential, Error> {
        let tx = self.client.transaction().await?;
        let row=tx.query_opt("SELECT a.service_user,e.device_id,e.service_session,a.state FROM enrollments e JOIN accounts a USING(account_id)
            WHERE e.account_id=$1 AND e.did=$2 AND e.state='active' AND a.integrated FOR SHARE OF e,a",&[&account,&self.did]).await?.ok_or(Error::KeyNotEnrolled)?;
        super::account_state(row.get(3))?;
        let user = ServiceUser(row.get::<_, Option<String>>(0).ok_or(Error::Conflict)?);
        let device = DeviceId(row.get::<_, Option<String>>(1).ok_or(Error::Conflict)?);
        let session = SessionId(row.get::<_, Option<String>>(2).ok_or(Error::Conflict)?);
        match backend.call(backend.service.user_state(&user)).await? {
            AccountState::Active => {}
            AccountState::Locked => return Err(Error::AccountLocked),
            AccountState::Deactivated => return Err(Error::AccountDeactivated),
        }
        if let Some(nonce) = nonce {
            // Retain the account and key locks across service issuance, while
            // durably spending this nonce before a potentially lost response.
            let mut client = self.database.connect().await?;
            let claim = client.transaction().await?;
            nonce.claim(&claim, &self.did).await?;
            claim.commit().await?;
        }
        let credentials = backend
            .call(backend.service.regenerate(&session, backend.token_lifetime))
            .await?;
        if credentials.device != device || credentials.session != session {
            return Err(Error::Conflict);
        }
        tx.commit().await?;
        Ok(credentials)
    }

    pub async fn reconcile(
        &mut self,
        id: &str,
        backend: &Backend<'_>,
        now: i64,
        expiry: i64,
    ) -> Result<(), Error> {
        let mut op = self.operation(id).await?;
        if matches!(op.step.as_str(), "completed" | "abandoned") {
            return Ok(());
        }
        if op.kind == "remove" {
            self.finish(id, backend, now).await?;
            return Ok(());
        }
        let updated: i64 = self
            .client
            .query_one(
                "SELECT updated_at FROM operations WHERE operation_id=$1::text::uuid",
                &[&id],
            )
            .await?
            .get(0);
        if op.step != "abandoning" {
            if updated > now.saturating_sub(expiry) {
                return Ok(());
            }
            self.step(&op, "abandoning", now).await?;
            op = self.operation(id).await?;
        }
        // If a response was lost, claim the upstream reference atomically before
        // touching it. Unique constraints prevent adopting another account's objects.
        let mut user = op.service_user.clone().map(ServiceUser);
        if user.is_none() && op.kind == "signup" {
            let name = op.username.as_deref().ok_or(Error::Conflict)?;
            user = backend.call(backend.service.find_user(name)).await?;
            if let Some(user) = &user {
                self.record_user(&op, user, "abandoning", now).await?;
            }
        }
        if let Some(user) = user {
            let device = DeviceId(op.device.clone().ok_or(Error::Conflict)?);
            let session = match &op.session {
                Some(session) => Some(SessionId(session.clone())),
                None => {
                    backend
                        .call(backend.service.find_session(&user, &device))
                        .await?
                }
            };
            if let Some(session) = session {
                self.record_session(&op, &session, "abandoning", now)
                    .await?;
                backend.call(backend.service.revoke(&session)).await?;
                backend
                    .call(backend.service.remove_device(&user, &device))
                    .await?;
            }
            if op.kind == "signup" {
                backend
                    .call(backend.service.set_state(&user, AccountState::Locked))
                    .await?;
            }
        }
        let tx = self.client.transaction().await?;
        tx.execute(
            "UPDATE enrollments SET state='abandoned' WHERE enrollment_id=$1::text::uuid",
            &[&op.enrollment],
        )
        .await?;
        if op.kind == "signup" {
            tx.execute(
                "UPDATE accounts SET state='abandoned' WHERE account_id=$1",
                &[&op.account_id],
            )
            .await?;
        }
        tx.execute("UPDATE operations SET step='abandoned',updated_at=$2 WHERE operation_id=$1::text::uuid",&[&id,&now]).await?;
        tx.commit().await?;
        Ok(())
    }
}
