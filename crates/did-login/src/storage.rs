//! Durable account and enrollment storage. Each operation advances under a dedicated
//! PostgreSQL connection. Closing that connection releases its per-DID advisory lock.
use crate::{integration::ServiceError, oidc::code_verifier_digest};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use did_sig::PublicKey;
use rand::{RngCore, rngs::OsRng};
use std::time::Duration;
use tokio::time::timeout;
use tokio_postgres::{Client, Config, NoTls, Row, Transaction};

pub mod operations;
const MIGRATION: &str = include_str!("../migrations/001_accounts.sql");

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Database,
    InvalidRequest,
    Replay,
    InProgress,
    Conflict,
    AccountReserved,
    UsernameTaken,
    KeyEnrolled,
    KeyNotEnrolled,
    AccountLocked,
    AccountPending,
    AccountDeactivated,
    CodeInvalid,
    AdmissionInvalid,
    LimitReached,
    UpstreamUnavailable,
    AdmissionRequired,
}
impl From<tokio_postgres::Error> for Error {
    fn from(error: tokio_postgres::Error) -> Self {
        match error.as_db_error().and_then(|d| d.constraint()) {
            Some("accounts_pkey") => Self::AccountReserved,
            Some("reserved_service_name") => Self::UsernameTaken,
            Some("one_live_enrollment") => Self::KeyEnrolled,
            Some("admission_uses_pkey") => Self::AdmissionInvalid,
            Some("operations_code_verifier_key") => Self::CodeInvalid,
            Some("accounts_service_user_key" | "enrollments_service_session_key") => Self::Conflict,
            _ => Self::Database,
        }
    }
}
impl From<ServiceError> for Error {
    fn from(error: ServiceError) -> Self {
        match error {
            ServiceError::Unavailable => Self::UpstreamUnavailable,
            ServiceError::Denied => Self::AccountLocked,
            ServiceError::Conflict => Self::Conflict,
            ServiceError::Unsupported => Self::InvalidRequest,
            ServiceError::Missing => Self::UpstreamUnavailable,
        }
    }
}

#[derive(Clone)]
pub struct Database(Config);
impl Database {
    /// The deployment supplies a private PostgreSQL transport.
    pub fn new(config: Config) -> Self {
        Self(config)
    }

    pub async fn connect(&self) -> Result<Client, Error> {
        let (client, connection) = timeout(Duration::from_secs(5), self.0.connect(NoTls))
            .await
            .map_err(|_| Error::Database)??;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        client
            .batch_execute("SET statement_timeout='10s'; SET lock_timeout='5s'")
            .await?;
        Ok(client)
    }

    pub async fn migrate(&self) -> Result<(), Error> {
        let mut client = self.connect().await?;
        let tx = client.transaction().await?;
        tx.batch_execute("SELECT pg_advisory_xact_lock(814575021211022250); CREATE TABLE IF NOT EXISTS siwk_migrations (version integer PRIMARY KEY)").await?;
        let sources = [
            MIGRATION,
            include_str!("../migrations/002_device_label.sql"),
            include_str!("../migrations/003_administration.sql"),
            include_str!("../migrations/004_oidc.sql"),
            include_str!("../migrations/005_logout.sql"),
            include_str!("../migrations/006_evaluation.sql"),
        ];
        for (index, source) in sources.iter().enumerate() {
            let version = (index + 1) as i32;
            if tx
                .query_opt(
                    "SELECT 1 FROM siwk_migrations WHERE version=$1",
                    &[&version],
                )
                .await?
                .is_none()
            {
                tx.batch_execute(source).await?;
                tx.execute("INSERT INTO siwk_migrations VALUES ($1)", &[&version])
                    .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    async fn guard_connection(&self, did: &str) -> Result<Guard, Error> {
        let did = PublicKey::from_did(did)
            .map_err(|_| Error::InvalidRequest)?
            .canonical_did();
        Ok(Guard {
            client: self.connect().await?,
            did,
            database: self.clone(),
        })
    }

    pub async fn lock(&self, did: &str) -> Result<Guard, Error> {
        let guard = self.guard_connection(did).await?;
        let acquired: bool = guard
            .client
            .query_one(
                "SELECT pg_try_advisory_lock(hashtextextended($1, 817533))",
                &[&guard.did],
            )
            .await?
            .get(0);
        if !acquired {
            return Err(Error::InProgress);
        }
        Ok(guard)
    }

    pub async fn login_guard(&self, did: &str) -> Result<Guard, Error> {
        let guard = self.guard_connection(did).await?;
        guard.wait_for_lock().await?;
        Ok(guard)
    }

    /// Rejoin the signup after the network call. Only the live ticket owner can
    /// consume the decision, and it must hold the DID lock to proceed.
    pub async fn complete_evaluation(&self, did: &str, ticket: &str) -> Result<Guard, Error> {
        let guard = self.guard_connection(did).await?;
        let locked = guard.wait_for_lock().await;
        // Also release our own ticket on lock timeout, on this same connection.
        guard.finish_evaluation(ticket).await?;
        locked.map_err(|e| {
            if e.code() == Some(&tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE) {
                Error::InProgress
            } else {
                e.into()
            }
        })?;
        Ok(guard)
    }

    pub async fn prune_nonces(&self, now: i64) -> Result<u64, Error> {
        Ok(self
            .connect()
            .await?
            .execute(
                "DELETE FROM nonce_claims WHERE retain_through < $1",
                &[&now],
            )
            .await?)
    }

    pub async fn authorize_code(
        &self,
        account: &str,
        bound: Option<&str>,
        display_name: Option<&str>,
        expiry: i64,
    ) -> Result<String, Error> {
        let mut client = self.connect().await?;
        let tx = client.transaction().await?;
        ensure_active(&tx, account).await?;
        let code = issue_code(&tx, account, bound, display_name, expiry).await?;
        tx.commit().await?;
        Ok(code)
    }
}

async fn issue_code(
    tx: &Transaction<'_>,
    account: &str,
    bound: Option<&str>,
    display_name: Option<&str>,
    expiry: i64,
) -> Result<String, Error> {
    let bound = bound
        .map(|did| PublicKey::from_did(did).map(|k| k.canonical_did()))
        .transpose()
        .map_err(|_| Error::InvalidRequest)?;
    let code = random_code()?;
    tx.execute("INSERT INTO enrollment_codes(verifier,account_id,bound_did,display_name,expires_at) VALUES ($1,$2,$3,$4,$5)",
                &[&code_verifier_digest(&code),&account,&bound,&display_name,&expiry]).await?;
    Ok(code)
}

pub(crate) fn random_code() -> Result<String, Error> {
    let mut bytes = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| Error::Database)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub struct Nonce<'a> {
    pub value: &'a str,
    pub retain_through: i64,
}
impl Nonce<'_> {
    pub async fn claim(&self, tx: &Transaction<'_>, did: &str) -> Result<(), Error> {
        let changed = tx
            .execute(
                "INSERT INTO nonce_claims VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
                &[&did, &self.value, &self.retain_through],
            )
            .await?;
        if changed == 0 {
            Err(Error::Replay)
        } else {
            Ok(())
        }
    }
}

pub struct Guard {
    database: Database,
    pub(super) client: Client,
    pub(super) did: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operation {
    pub id: String,
    pub account_id: String,
    pub enrollment: String,
    pub kind: String,
    pub step: String,
    pub key_state: String,
    pub username: Option<String>,
    pub device: Option<String>,
    pub session: Option<String>,
    pub service_user: Option<String>,
}
const OP_FIELDS:&str="SELECT o.operation_id::text,e.account_id,e.enrollment_id::text,o.kind,o.step,e.state,a.username,e.device_id,e.service_session,a.service_user
    FROM operations o JOIN enrollments e USING(enrollment_id) JOIN accounts a USING(account_id)";
impl From<Row> for Operation {
    fn from(r: Row) -> Self {
        Self {
            id: r.get(0),
            account_id: r.get(1),
            enrollment: r.get(2),
            kind: r.get(3),
            step: r.get(4),
            key_state: r.get(5),
            username: r.get(6),
            device: r.get(7),
            session: r.get(8),
            service_user: r.get(9),
        }
    }
}

pub enum Admission<'a> {
    Evaluation {
        endpoint: &'a str,
        time: i64,
    },
    Open,
    Approval,
    Issuer {
        issuer: &'a str,
        jti: &'a str,
        reference: Option<&'a str>,
        limit: i64,
    },
}
impl Admission<'_> {
    async fn reserve(
        &self,
        tx: &Transaction<'_>,
        account: &str,
        username: Option<&str>,
        integrated: bool,
    ) -> Result<(), Error> {
        let (mode, issuer, reference) = match self {
            Self::Evaluation { endpoint, .. } => ("evaluation", Some(*endpoint), Some("signup")),
            Self::Open => ("open", None, None),
            Self::Approval => ("approval", None, None),
            Self::Issuer {
                issuer, reference, ..
            } => ("issuer", Some(*issuer), *reference),
        };
        let approval = matches!(self, Self::Approval);
        let state = if integrated {
            "creating"
        } else if approval {
            "pending"
        } else {
            "active"
        };
        let evaluated_at = match self {
            Self::Evaluation { time, .. } => Some(*time),
            _ => None,
        };
        tx.execute("INSERT INTO accounts(account_id,username,integrated,state,admission_mode,admission_issuer,admission_ref,admission_evaluated_at)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",&[&account,&username,&integrated,&state,&mode,&issuer,&reference,&evaluated_at]).await?;
        if approval {
            let code = random_code()?[..10].to_string();
            tx.execute(
                "UPDATE accounts SET approval_code=$1 WHERE account_id=$2",
                &[&code, &account],
            )
            .await?;
        }
        let (kind, identity, limit) = match self {
            Self::Issuer {
                issuer, jti, limit, ..
            } => {
                tx.execute(
                    "INSERT INTO admission_uses VALUES ($1,$2,$3)",
                    &[issuer, jti, &account],
                )
                .await?;
                ("issuer", *issuer, *limit)
            }
            Self::Open | Self::Approval | Self::Evaluation { .. } => return Ok(()),
        };
        if limit < 1 {
            return Err(Error::LimitReached);
        }
        let n = tx
            .execute(
                "INSERT INTO signup_counters VALUES ($1,$2,1) ON CONFLICT (kind,identity) DO UPDATE
            SET used=signup_counters.used+1 WHERE signup_counters.used < $3",
                &[&kind, &identity, &limit],
            )
            .await?;
        if n == 1 {
            Ok(())
        } else {
            Err(Error::LimitReached)
        }
    }
}

async fn ensure_active(tx: &Transaction<'_>, account: &str) -> Result<(), Error> {
    let row = tx
        .query_opt(
            "SELECT state FROM accounts WHERE account_id=$1 FOR SHARE",
            &[&account],
        )
        .await?
        .ok_or(Error::KeyNotEnrolled)?;
    account_state(row.get(0))
}

pub(crate) fn account_state(state: &str) -> Result<(), Error> {
    match state {
        "active" => Ok(()),
        "pending" => Err(Error::AccountPending),
        "deactivated" => Err(Error::AccountDeactivated),
        _ => Err(Error::AccountLocked),
    }
}

impl Guard {
    pub async fn authorize_device(
        &mut self,
        account: &str,
        bound: Option<&str>,
        display: Option<&str>,
        expiry: i64,
        nonce: &Nonce<'_>,
    ) -> Result<String, Error> {
        let tx = self.client.transaction().await?;
        let row=tx.query_opt("SELECT a.state FROM accounts a JOIN enrollments e USING(account_id) WHERE e.account_id=$1 AND e.did=$2 AND e.state='active' FOR SHARE OF a,e",&[&account,&self.did]).await?.ok_or(Error::KeyNotEnrolled)?;
        account_state(row.get(0))?;
        let code = issue_code(&tx, account, bound, display, expiry).await?;
        nonce.claim(&tx, &self.did).await?;
        tx.commit().await?;
        Ok(code)
    }
    pub async fn service_user(&self, account: &str) -> Result<String, Error> {
        self.client
            .query_one(
                "SELECT service_user FROM accounts WHERE account_id=$1",
                &[&account],
            )
            .await?
            .get::<_, Option<String>>(0)
            .ok_or(Error::Conflict)
    }
    pub async fn active_enrollment(&self, account: &str) -> Result<(), Error> {
        let row=self.client.query_opt("SELECT a.state FROM enrollments e JOIN accounts a USING(account_id) WHERE e.account_id=$1 AND e.did=$2 AND e.state='active'", &[&account,&self.did]).await?.ok_or(Error::KeyNotEnrolled)?;
        account_state(row.get(0))
    }
    pub async fn operation(&self, id: &str) -> Result<Operation, Error> {
        self.client
            .query_opt(
                &format!("{OP_FIELDS} WHERE o.operation_id=$1::text::uuid AND e.did=$2"),
                &[&id, &self.did],
            )
            .await?
            .map(Operation::from)
            .ok_or(Error::Conflict)
    }

    /// Called under the DID lock. A ticket fences a delayed or cancelled decision.
    pub async fn begin_evaluation(&self) -> Result<String, Error> {
        if self.client.query_opt(
            "SELECT 1 FROM signup_evaluation_slots WHERE did=$1 AND expires_at>clock_timestamp()",
            &[&self.did],
        ).await?.is_some() {
            return Err(Error::InProgress);
        }
        let row = self
            .client
            .query_opt(
                "WITH free AS (SELECT slot FROM signup_evaluation_slots
             WHERE expires_at IS NULL OR expires_at<=clock_timestamp()
             ORDER BY slot LIMIT 1 FOR UPDATE SKIP LOCKED)
             UPDATE signup_evaluation_slots s SET did=$1, ticket=gen_random_uuid(),
             expires_at=clock_timestamp()+interval '15 seconds'
             FROM free WHERE s.slot=free.slot RETURNING s.ticket::text",
                &[&self.did],
            )
            .await?
            .ok_or(Error::UpstreamUnavailable)?;
        Ok(row.get(0))
    }

    async fn wait_for_lock(&self) -> Result<(), tokio_postgres::Error> {
        self.client
            .query_one(
                "SELECT pg_advisory_lock(hashtextextended($1,817533))",
                &[&self.did],
            )
            .await?;
        Ok(())
    }

    async fn finish_evaluation(&self, ticket: &str) -> Result<(), Error> {
        let changed = self
            .client
            .execute(
                "UPDATE signup_evaluation_slots SET did=NULL, ticket=NULL, expires_at=NULL
             WHERE did=$1 AND ticket=$2::text::uuid AND expires_at>clock_timestamp()",
                &[&self.did, &ticket],
            )
            .await?;
        if changed == 1 {
            Ok(())
        } else {
            Err(Error::UpstreamUnavailable)
        }
    }

    /// Find active signup results and interrupted reservations before consulting admission.
    pub async fn signup_retry(&self, username: Option<&str>) -> Result<Option<Operation>, Error> {
        let sql = format!(
            "{OP_FIELDS} WHERE e.did=$1 AND e.state IN ('active','adding','removing') AND o.kind IN ('signup','enroll')"
        );
        let row = self.client.query_opt(&sql, &[&self.did]).await?;
        if let Some(row) = row {
            let op = Operation::from(row);
            if op.key_state == "removing" || op.step == "abandoning" {
                return Err(Error::InProgress);
            }
            if op.key_state == "adding" && op.kind != "signup" {
                return Err(Error::KeyEnrolled);
            }
            if username.is_some() && username != op.username.as_deref() {
                return Err(if op.key_state == "active" {
                    Error::KeyEnrolled
                } else {
                    Error::Conflict
                });
            }
            return Ok(Some(op));
        }
        if self
            .client
            .query_opt("SELECT 1 FROM accounts WHERE account_id=$1", &[&self.did])
            .await?
            .is_some()
        {
            return Err(Error::AccountReserved);
        }
        Ok(None)
    }

    pub async fn signup(
        &mut self,
        username: Option<&str>,
        admission: Option<&Admission<'_>>,
        integrated: bool,
        nonce: &Nonce<'_>,
        now: i64,
    ) -> Result<Operation, Error> {
        let retry = self.signup_retry(username).await?;
        let tx = self.client.transaction().await?;
        if let Some(op) = retry {
            nonce.claim(&tx, &self.did).await?;
            tx.commit().await?;
            return Ok(op);
        }
        let admission = admission.ok_or(Error::AdmissionRequired)?;
        if integrated && username.is_none() {
            return Err(Error::InvalidRequest);
        }
        admission
            .reserve(&tx, &self.did, username, integrated)
            .await?;
        let id = allocate(&tx, &self.did, &self.did, integrated, "signup", None, now).await?;
        nonce.claim(&tx, &self.did).await?;
        tx.commit().await?;
        self.operation(&id).await
    }

    pub async fn enroll(
        &mut self,
        account: &str,
        code: &str,
        nonce: &Nonce<'_>,
        now: i64,
    ) -> Result<Operation, Error> {
        self.enroll_named(account, code, None, nonce, now).await
    }

    pub async fn enroll_named(
        &mut self,
        account: &str,
        code: &str,
        display: Option<&str>,
        nonce: &Nonce<'_>,
        now: i64,
    ) -> Result<Operation, Error> {
        let verifier = code_verifier_digest(code);
        let tx = self.client.transaction().await?;
        ensure_active(&tx, account).await?;
        let sql = format!("{OP_FIELDS} WHERE o.code_verifier=$1 AND e.account_id=$2 AND e.did=$3");
        if let Some(r) = tx
            .query_opt(&sql, &[&verifier, &account, &self.did])
            .await?
        {
            let op = Operation::from(r);
            if !matches!(op.key_state.as_str(), "active" | "adding") || op.step == "abandoning" {
                return Err(Error::CodeInvalid);
            }
            nonce.claim(&tx, &self.did).await?;
            tx.commit().await?;
            return Ok(op);
        }
        if tx
            .query_opt(
                "SELECT 1 FROM enrollments WHERE did=$1 AND state='adding'",
                &[&self.did],
            )
            .await?
            .is_some()
        {
            return Err(Error::Conflict);
        }
        let row=tx.query_opt("SELECT c.bound_did,c.expires_at,a.integrated,c.display_name FROM enrollment_codes c JOIN accounts a USING(account_id)
            WHERE c.verifier=$1 AND c.account_id=$2 AND NOT EXISTS (SELECT 1 FROM operations o WHERE o.code_verifier=c.verifier) FOR UPDATE OF c",&[&verifier,&account]).await?.ok_or(Error::CodeInvalid)?;
        let bound: Option<&str> = row.get(0);
        if bound.is_some_and(|b| b != self.did) || row.get::<_, i64>(1) <= now {
            return Err(Error::CodeInvalid);
        }
        let id = allocate(
            &tx,
            account,
            &self.did,
            row.get(2),
            "enroll",
            Some(&verifier),
            now,
        )
        .await?;
        if let Some(name) = display.or(row.get::<_, Option<&str>>(3)) {
            tx.execute("UPDATE enrollments SET display_name=$1 WHERE enrollment_id=(SELECT enrollment_id FROM operations WHERE operation_id=$2::text::uuid)",&[&name,&id]).await?;
        }
        nonce.claim(&tx, &self.did).await?;
        tx.commit().await?;
        self.operation(&id).await
    }

    /// This guard belongs to the target. The endpoint authenticates the actor in
    /// this transaction before calling the same removal primitive as reconciliation.
    pub async fn remove(
        &mut self,
        account: &str,
        actor: &str,
        nonce: &Nonce<'_>,
        now: i64,
    ) -> Result<Operation, Error> {
        self.remove_as(account, Some((actor, nonce)), now).await
    }

    pub async fn admin_remove(&mut self, account: &str, now: i64) -> Result<Operation, Error> {
        self.remove_as(account, None, now).await
    }

    async fn remove_as(
        &mut self,
        account: &str,
        actor: Option<(&str, &Nonce<'_>)>,
        now: i64,
    ) -> Result<Operation, Error> {
        let tx = self.client.transaction().await?;
        if let Some((actor, _)) = actor {
            ensure_active(&tx, account).await?;
            if tx.query_opt("SELECT 1 FROM enrollments WHERE account_id=$1 AND did=$2 AND state='active' FOR SHARE",&[&account,&actor]).await?.is_none(){return Err(Error::KeyNotEnrolled);}
        }
        let target=tx.query_opt("SELECT e.enrollment_id::text,a.integrated,e.state FROM enrollments e JOIN accounts a USING(account_id)
            WHERE e.account_id=$1 AND e.did=$2 ORDER BY generation DESC LIMIT 1 FOR UPDATE OF e",&[&account,&self.did]).await?.ok_or(Error::KeyNotEnrolled)?;
        let enrollment: String = target.get(0);
        match target.get::<_, &str>(2) {
            "removed" | "removing" => {
                let prior = tx
                    .query_one(
                        &format!(
                            "{OP_FIELDS} WHERE e.enrollment_id=$1::text::uuid AND o.kind='remove'"
                        ),
                        &[&enrollment],
                    )
                    .await?;
                if let Some((actor, nonce)) = actor {
                    nonce.claim(&tx, actor).await?;
                }
                tx.commit().await?;
                return Ok(Operation::from(prior));
            }
            "active" => {}
            _ => return Err(Error::KeyNotEnrolled),
        }
        let integrated: bool = target.get(1);
        let state = if integrated { "removing" } else { "removed" };
        let step = if integrated { "revoking" } else { "completed" };
        tx.execute(
            "UPDATE enrollments SET state=$1 WHERE enrollment_id=$2::text::uuid",
            &[&state, &enrollment],
        )
        .await?;
        let id:String=tx.query_one("INSERT INTO operations (kind,enrollment_id,step,updated_at) VALUES ('remove',$1::text::uuid,$2,$3)
            ON CONFLICT (enrollment_id,kind) DO UPDATE SET enrollment_id=EXCLUDED.enrollment_id RETURNING operation_id::text",&[&enrollment,&step,&now]).await?.get(0);
        if let Some((actor, nonce)) = actor {
            nonce.claim(&tx, actor).await?;
        }
        tx.commit().await?;
        self.operation(&id).await
    }
}

async fn allocate(
    tx: &Transaction<'_>,
    account: &str,
    did: &str,
    integrated: bool,
    kind: &str,
    code: Option<&str>,
    now: i64,
) -> Result<String, Error> {
    let state = if integrated { "adding" } else { "active" };
    let step = if integrated { "reserved" } else { "completed" };
    let enrollment:String=tx.query_one("INSERT INTO enrollments (account_id,did,state,device_id) VALUES ($1,$2,$3,
        CASE WHEN $4 THEN replace(gen_random_uuid()::text,'-','') END) RETURNING enrollment_id::text",&[&account,&did,&state,&integrated]).await?.get(0);
    Ok(tx.query_one("INSERT INTO operations(kind,enrollment_id,code_verifier,step,updated_at) VALUES ($1,$2::text::uuid,$3,$4,$5) RETURNING operation_id::text",
        &[&kind,&enrollment,&code,&step,&now]).await?.get(0))
}
