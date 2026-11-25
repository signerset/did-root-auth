//! Operator traffic is served by a dedicated listener with a distinct credential.
use super::*;
use crate::integration::{AccountState, ServiceUser};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

pub(super) fn credential() -> Result<Option<[u8; 32]>, &'static str> {
    let Some(path) = env::var_os("DID_LOGIN_ADMIN_CREDENTIAL_FILE") else {
        return Ok(None);
    };
    let raw = fs::read_to_string(path).map_err(|_| "cannot read operator credential")?;
    let secret = raw.trim_end();
    if secret.len() < 32 || !secret.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("invalid operator credential");
    }
    Ok(Some(Sha256::digest(secret).into()))
}
pub(super) async fn listener(
    provider: &Provider,
) -> Result<Option<TcpListener>, Box<dyn std::error::Error>> {
    let addr = env::var("DID_LOGIN_ADMIN_LISTEN").ok();
    match (addr, provider.admin_hash.is_some()) {
        (None, false) => Ok(None),
        (Some(addr), true) => Ok(Some(TcpListener::bind(addr.parse::<SocketAddr>()?).await?)),
        _ => Err("configure the operator listener and credential together".into()),
    }
}
pub(super) fn router(provider: Arc<Provider>) -> Router {
    Router::new()
        .route("/admin/v1/operations", post(handle))
        .with_state(provider)
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    RegisterService {
        registration: clients::Registration,
        client_secret: Option<String>,
    },
    ChangeService {
        registration: clients::Registration,
        client_secret: Option<String>,
    },
    RemoveService {
        client_id: String,
    },
    PublishKey {
        algorithm: String,
    },
    ActivateKey {
        kid: String,
    },
    RetireKey {
        kid: String,
    },
    Inspect {
        account_id: String,
    },
    RecoveryCode {
        account_id: String,
        new_did: Option<String>,
    },
    Remove {
        account_id: String,
        did: String,
    },
    SetState {
        account_id: String,
        state: String,
    },
    Lookup {
        issuer: String,
        reference: String,
    },
    LockMatching {
        issuer: String,
        reference: String,
    },
    ListIncomplete,
    Reconcile,
    SetIssuers {
        issuers: Vec<IssuerConfig>,
    },
}
async fn handle(
    State(provider): State<Arc<Provider>>,
    request: Request,
) -> Result<Response, Problem> {
    let supplied = header(request.headers(), "authorization")?
        .strip_prefix("Bearer ")
        .ok_or(Problem::new(401, "unauthorized"))?;
    let presented: [u8; 32] = Sha256::digest(supplied).into();
    if !provider
        .admin_hash
        .is_some_and(|expected| bool::from(expected.ct_eq(&presented)))
    {
        return Err(Problem::new(401, "unauthorized"));
    }
    let bytes = to_bytes(request.into_body(), LIMIT)
        .await
        .map_err(|_| Problem::invalid())?;
    let command = serde_json::from_slice(&bytes).map_err(|_| Problem::invalid())?;
    let data = match command {
        Command::RegisterService {
            registration,
            client_secret,
        } => {
            provider
                .save_client(registration, client_secret, false)
                .await?
        }
        Command::ChangeService {
            registration,
            client_secret,
        } => {
            provider
                .save_client(registration, client_secret, true)
                .await?
        }
        Command::RemoveService { client_id } => {
            let count = provider
                .database
                .connect()
                .await?
                .execute("DELETE FROM oidc_clients WHERE client_id=$1", &[&client_id])
                .await
                .map_err(Error::from)?;
            if count != 1 {
                return Err(Problem::invalid());
            }
            json!({})
        }
        Command::PublishKey { algorithm } => {
            provider
                .keys
                .publish(&provider.database, &algorithm)
                .await?
        }
        Command::ActivateKey { kid } => keys::key_state(&provider.database, &kid, true).await?,
        Command::RetireKey { kid } => keys::key_state(&provider.database, &kid, false).await?,
        Command::Inspect { account_id } => provider.inspect_account(&account_id).await?,
        Command::RecoveryCode {
            account_id,
            new_did,
        } => {
            let seconds = provider.enrollment_seconds;
            let code = provider
                .database
                .authorize_code(
                    &account_id,
                    new_did.as_deref(),
                    None,
                    now() + i64::from(seconds),
                )
                .await?;
            json!({"enrollment_code":code,"expires_in":seconds})
        }
        Command::Remove { account_id, did } => {
            let mut guard = provider.database.lock(&did).await?;
            let op = guard.admin_remove(&account_id, now()).await?;
            if let Some(backend) = provider.backend() {
                guard.finish(&op.id, &backend, now()).await?;
            }
            json!({})
        }
        Command::SetState { account_id, state } => {
            provider.change_state(&account_id, Some(&state)).await?;
            json!({})
        }
        Command::ListIncomplete => {
            let operations = provider.database.stalled(i64::MAX, 1000).await?;
            json!({"operations":operations.into_iter().map(|(did,id)|json!({"did":did,"operation_id":id})).collect::<Vec<_>>()})
        }
        Command::Reconcile => {
            let expiry = number("DID_LOGIN_ABANDON_AFTER", 86400, 1, 2592000)
                .map_err(|_| Problem::invalid())?;
            provider.reconcile_once(0, expiry).await?;
            json!({})
        }
        Command::Lookup { issuer, reference } => {
            json!({"accounts":provider.lookup(&issuer,&reference).await?})
        }
        Command::LockMatching { issuer, reference } => {
            let accounts = provider.lookup(&issuer, &reference).await?;
            for account in &accounts {
                provider.change_state(account, Some("locked")).await?;
            }
            json!({"accounts":accounts})
        }
        Command::SetIssuers { issuers } => {
            let value = serde_json::to_value(&issuers).map_err(|_| Problem::invalid())?;
            AdmissionKeys::new(issuers).map_err(|_| Problem::invalid())?;
            provider
                .database
                .connect()
                .await?
                .execute(
                    "INSERT INTO signup_policy(name,value) VALUES ('issuers',$1)
                ON CONFLICT(name) DO UPDATE SET value=EXCLUDED.value",
                    &[&value],
                )
                .await
                .map_err(Error::from)?;
            json!({})
        }
    };
    Ok(([("cache-control", "no-store")], Json(data)).into_response())
}

impl Provider {
    pub(super) async fn stored_keys(&self) -> Result<Option<AdmissionKeys>, Error> {
        let row = self
            .database
            .connect()
            .await?
            .query_opt("SELECT value FROM signup_policy WHERE name='issuers'", &[])
            .await?;
        row.map(|r| {
            let entries = serde_json::from_value(r.get(0)).map_err(|_| Error::Database)?;
            AdmissionKeys::new(entries).map_err(|_| Error::Database)
        })
        .transpose()
    }
    pub(super) async fn pending_code(&self, account: &str) -> Result<Option<String>, Error> {
        Ok(self
            .database
            .connect()
            .await?
            .query_opt(
                "SELECT approval_code FROM accounts WHERE account_id=$1 AND state='pending'",
                &[&account],
            )
            .await?
            .and_then(|r| r.get(0)))
    }
    async fn inspect_account(&self, account: &str) -> Result<Value, Error> {
        let client = self.database.connect().await?;
        client.query_opt("SELECT jsonb_build_object('account_id',a.account_id,'account_status',a.state,'username',a.username,
            'approval_code',CASE WHEN a.state='pending' THEN a.approval_code END,
            'admission',jsonb_strip_nulls(jsonb_build_object('type',a.admission_mode,'issuer',a.admission_issuer,'ref',a.admission_ref)),
            'enrollments',COALESCE((SELECT jsonb_agg(jsonb_build_object('did',e.did,'state',e.state,'device_id',e.device_id,'device_display_name',e.display_name)
                ORDER BY e.generation) FROM enrollments e WHERE e.account_id=a.account_id),'[]'::jsonb))
            FROM accounts a WHERE a.account_id=$1",&[&account]).await?.map(|r|r.get(0)).ok_or(Error::KeyNotEnrolled)
    }
    async fn lookup(&self, issuer: &str, reference: &str) -> Result<Vec<String>, Error> {
        Ok(self.database.connect().await?.query("SELECT account_id FROM accounts WHERE admission_issuer=$1 AND admission_ref=$2 ORDER BY account_id",
            &[&issuer,&reference]).await?.iter().map(|r|r.get(0)).collect())
    }

    /// A failed upstream call keeps a durable transition for the next reconciliation.
    /// Disable local issuance first. For reactivation, update the service before making the account active locally.
    pub(super) async fn change_state(
        &self,
        account: &str,
        request: Option<&str>,
    ) -> Result<(), Error> {
        let mut client = self.database.connect().await?;
        let locked: bool = client
            .query_one(
                "SELECT pg_try_advisory_lock(hashtextextended($1,817534))",
                &[&account],
            )
            .await?
            .get(0);
        if !locked {
            return Err(Error::InProgress);
        }
        let tx = client.transaction().await?;
        let row = tx
            .query_opt(
                "SELECT state,service_user,integrated FROM accounts WHERE account_id=$1 FOR UPDATE",
                &[&account],
            )
            .await?
            .ok_or(Error::KeyNotEnrolled)?;
        let current: &str = row.get(0);
        let user: Option<String> = row.get(1);
        let integrated: bool = row.get(2);
        let persisted: Option<String> = tx
            .query_opt(
                "SELECT desired FROM admin_transitions WHERE account_id=$1",
                &[&account],
            )
            .await?
            .map(|r| r.get(0));
        let Some(desired) = request.or(persisted.as_deref()) else {
            return Ok(());
        };
        let state = match desired {
            "active" => AccountState::Active,
            "locked" => AccountState::Locked,
            "deactivated" => AccountState::Deactivated,
            _ => return Err(Error::InvalidRequest),
        };
        if current == "deactivated" && desired != "deactivated"
            || matches!(current, "creating" | "abandoned")
        {
            return Err(Error::Conflict);
        }
        if request.is_some() {
            if state != AccountState::Active {
                tx.execute(
                    "UPDATE accounts SET state=$1 WHERE account_id=$2",
                    &[&desired, &account],
                )
                .await?;
            }
            tx.execute("INSERT INTO admin_transitions VALUES ($1,$2) ON CONFLICT(account_id) DO UPDATE SET desired=EXCLUDED.desired",&[&account,&desired]).await?;
        }
        tx.commit().await?;
        if integrated {
            let backend = self.backend().ok_or(Error::UpstreamUnavailable)?;
            let user = ServiceUser(user.ok_or(Error::Conflict)?);
            backend
                .call(backend.service.set_state(&user, state))
                .await?;
        }
        let tx = client.transaction().await?;
        tx.execute(
            "UPDATE accounts SET state=$1 WHERE account_id=$2",
            &[&desired, &account],
        )
        .await?;
        tx.execute(
            "DELETE FROM admin_transitions WHERE account_id=$1",
            &[&account],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
