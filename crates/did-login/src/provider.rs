//! Generic SIWK provider HTTP surface. Integrations are supplied by the service image.
use crate::{
    config::{Admission as Mode, Config},
    integration::{Credential, Integration},
    issuer::{self, TrustedKey},
    storage::{Admission, Database, Error, Guard, Nonce, Operation, operations::Backend},
};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use jsonwebtoken::{Algorithm, DecodingKey};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    env, fs,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use url::Url;

mod admin;
mod clients;
mod evaluation;
mod oauth;
const COMPLETION: &str = "/did-root-auth/v1/authorize";
mod keys;
mod logout;
mod tokens;
const DIRECT: &str = "/did-root-auth/v1/token";

const REG: &str = "/did-root-auth/v1/register";
const LOGIN: &str = "/did-root-auth/v1/login";
const AUTHORIZE_KEY: &str = "/did-root-auth/v1/keys/authorize";
const ENROLL_KEY: &str = "/did-root-auth/v1/keys/enroll";
const REMOVE_KEY: &str = "/did-root-auth/v1/keys/remove";
const LIMIT: usize = 64 * 1024;

#[derive(serde::Serialize, Deserialize)]
pub struct IssuerConfig {
    pub issuer: String,
    pub kid: Option<String>,
    pub alg: String,
    pub public_pem: String,
    pub limit: i64,
}
pub struct AdmissionKeys {
    keys: Vec<TrustedKey>,
    limits: HashMap<String, i64>,
}
impl AdmissionKeys {
    pub fn new(config: Vec<IssuerConfig>) -> Result<Self, &'static str> {
        let mut keys = Vec::new();
        let mut limits = HashMap::new();
        for item in config {
            if item.public_pem.contains("PRIVATE KEY") || item.issuer.is_empty() || item.limit < 1 {
                return Err("invalid issuer policy");
            }
            let (alg, key) = match item.alg.as_str() {
                "EdDSA" => (
                    Algorithm::EdDSA,
                    DecodingKey::from_ed_pem(item.public_pem.as_bytes()),
                ),
                "ES256" => (
                    Algorithm::ES256,
                    DecodingKey::from_ec_pem(item.public_pem.as_bytes()),
                ),
                _ => return Err("unsupported admission algorithm"),
            };
            if limits
                .insert(item.issuer.clone(), item.limit)
                .is_some_and(|v| v != item.limit)
            {
                return Err("inconsistent issuer quota");
            }
            if keys
                .iter()
                .any(|k: &TrustedKey| k.issuer == item.issuer && k.kid == item.kid)
            {
                return Err("duplicate issuer key identifier");
            }
            keys.push(TrustedKey {
                issuer: item.issuer,
                kid: item.kid,
                algorithm: alg,
                public_key: key.map_err(|_| "invalid admission public key")?,
            });
        }
        Ok(Self { keys, limits })
    }
}
pub struct Provider {
    pub database: Database,
    keys: keys::PrivateKeys,
    request_seconds: i64,
    code_seconds: i64,
    logout_http: reqwest::Client,
    logout_retry: i64,
    logout_deadline: i64,
    require_logout: bool,
    config: Config,
    base_url: String,
    service: Option<Arc<dyn Integration>>,
    admissions: AdmissionKeys,
    evaluator: Option<evaluation::Evaluator>,
    admin_hash: Option<[u8; 32]>,
    max_admission_seconds: u32,
    skew: u32,
    upstream_timeout: Duration,
    token_seconds: u32,
    enrollment_seconds: u32,
}

#[derive(Debug)]
pub struct Problem {
    status: StatusCode,
    code: &'static str,
}
impl Problem {
    fn new(status: u16, code: &'static str) -> Self {
        Self {
            status: StatusCode::from_u16(status).expect("fixed status"),
            code,
        }
    }
    fn invalid() -> Self {
        Self::new(400, "invalid_request")
    }
}
impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(json!({"error":self.code}))).into_response();
        if self.code == "operation_in_progress" {
            response
                .headers_mut()
                .insert("retry-after", "1".parse().unwrap());
        }
        response
            .headers_mut()
            .insert("cache-control", "no-store".parse().unwrap());
        response
    }
}
impl From<Error> for Problem {
    fn from(value: Error) -> Self {
        let (status, code) = match value {
            Error::Database | Error::UpstreamUnavailable => (503, "upstream_unavailable"),
            Error::InvalidRequest => (400, "invalid_request"),
            Error::Replay => (401, "replay"),
            Error::InProgress => (409, "operation_in_progress"),
            Error::Conflict => (409, "operation_conflict"),
            Error::AccountReserved => (409, "account_id_reserved"),
            Error::UsernameTaken => (409, "username_taken"),
            Error::KeyEnrolled => (409, "key_already_enrolled"),
            Error::KeyNotEnrolled => (403, "key_not_enrolled"),
            Error::AccountLocked => (403, "account_locked"),
            Error::AccountPending => (403, "account_pending"),
            Error::AccountDeactivated => (403, "account_deactivated"),
            Error::CodeInvalid => (403, "enrollment_code_invalid"),
            Error::AdmissionInvalid => (403, "admission_invalid"),
            Error::LimitReached => (429, "admission_limit_reached"),
            Error::AdmissionRequired => (403, "signup_closed"),
        };
        Self::new(status, code)
    }
}
impl From<did_sig::Error> for Problem {
    fn from(value: did_sig::Error) -> Self {
        let status = match value {
            did_sig::Error::InvalidRequest => 400,
            did_sig::Error::AudienceMismatch | did_sig::Error::IdentityMismatch => 403,
            _ => 401,
        };
        Self::new(status, value.code())
    }
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("provider clock")
        .as_secs() as i64
}
fn number<T: std::str::FromStr + Ord>(
    name: &str,
    default: T,
    min: T,
    max: T,
) -> Result<T, &'static str> {
    let value = match env::var(name) {
        Ok(s) => s.parse().map_err(|_| "invalid numeric provider setting")?,
        Err(_) => default,
    };
    if value < min || value > max {
        Err("provider setting outside its bounds")
    } else {
        Ok(value)
    }
}

impl Provider {
    pub async fn from_environment(
        service: Option<Arc<dyn Integration>>,
    ) -> Result<Arc<Self>, &'static str> {
        let issuer = env::var("DID_LOGIN_ISSUER").map_err(|_| "DID_LOGIN_ISSUER is required")?;
        let config = Config::from_settings(
            Some(&issuer),
            env::var("DID_LOGIN_SIGNUP_MODES").ok().as_deref(),
            env::var("DID_LOGIN_DEVELOPMENT").as_deref() == Ok("true"),
        )?;
        let evaluator = config
            .admission
            .contains(&Mode::Evaluation)
            .then(evaluation::Evaluator::from_environment)
            .transpose()?;
        let base_url = env::var("DID_LOGIN_BASE_URL").unwrap_or(issuer);
        let base = Url::parse(&base_url).map_err(|_| "invalid base URL")?;
        if base.origin() != config.issuer.origin()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err("base URL must use the configured issuer origin");
        }
        if let Some(service) = &service {
            validate_routes(service.extension_routes())?;
        }
        let admissions = if let Ok(file) = env::var("DID_LOGIN_ISSUER_KEYS_FILE") {
            let bytes = fs::read(file).map_err(|_| "cannot read issuer key file")?;
            AdmissionKeys::new(
                serde_json::from_slice(&bytes).map_err(|_| "invalid issuer key file")?,
            )?
        } else {
            AdmissionKeys::new(Vec::new())?
        };
        if config.admission.contains(&Mode::Issuer) && admissions.keys.is_empty() {
            return Err("issuer mode requires trusted admission keys");
        }
        if config.admission.contains(&Mode::Approval)
            && service.as_ref().is_some_and(|s| !s.rejects_locked_tokens())
        {
            return Err(
                "approval needs an integration that rejects locked sessions and regeneration",
            );
        }
        let mut pg = tokio_postgres::Config::new();
        let password_path = env::var_os("DID_LOGIN_DB_PASSWORD_FILE")
            .map(PathBuf::from)
            .ok_or("database password file required")?;
        let password =
            fs::read_to_string(password_path).map_err(|_| "cannot read database password file")?;
        pg.host(env::var("DID_LOGIN_DB_HOST").unwrap_or_else(|_| "postgres".into()))
            .port(number("DID_LOGIN_DB_PORT", 5432, 1, u16::MAX)?)
            .user(env::var("DID_LOGIN_DB_USER").unwrap_or_else(|_| "postgres".into()))
            .dbname(env::var("DID_LOGIN_DB_NAME").unwrap_or_else(|_| "didlogin".into()))
            .password(password.trim_end());
        let database = Database::new(pg);
        database
            .migrate()
            .await
            .map_err(|_| "provider database migration failed")?;
        Ok(Arc::new(Self {
            config,
            base_url,
            admissions,
            evaluator,
            keys: keys::PrivateKeys::open(&database).await?,
            request_seconds: number("DID_LOGIN_REQUEST_TTL", 120, 1, 600)?,
            code_seconds: number("DID_LOGIN_CODE_TTL", 60, 1, 60)?,
            logout_http: logout::http_client()?,
            logout_retry: number("DID_LOGIN_LOGOUT_RETRY", 30, 1, 3600)?,
            logout_deadline: number("DID_LOGIN_LOGOUT_DEADLINE", 86400, 1, 604800)?,
            require_logout: match env::var("DID_LOGIN_REQUIRE_LOGOUT").as_deref() {
                Ok("true") => true,
                Ok("false") | Err(_) => false,
                _ => return Err("invalid logout policy"),
            },
            admin_hash: admin::credential()?,
            database,
            service,
            max_admission_seconds: number("DID_LOGIN_ADMISSION_TTL", 600, 1, 3600)?,
            skew: number("DID_LOGIN_CLOCK_SKEW", 30, 0, 300)?,
            upstream_timeout: Duration::from_secs(number("DID_LOGIN_UPSTREAM_TIMEOUT", 5, 1, 60)?),
            enrollment_seconds: number("DID_LOGIN_ENROLLMENT_TTL", 600, 1, 600)?,
            token_seconds: number("DID_LOGIN_SESSION_TTL", 900, 1, 86400)?,
        }))
    }
    fn issuer(&self) -> String {
        self.config.issuer.origin().ascii_serialization()
    }
    fn backend(&self) -> Option<Backend<'_>> {
        self.service.as_deref().map(|service| Backend {
            service,
            request_timeout: self.upstream_timeout,
            token_lifetime: self.token_seconds,
        })
    }
    pub fn router(self: Arc<Self>) -> Router {
        let mut router = Router::new()
            .route(REG, post(signed_request))
            .route(DIRECT, post(signed_request))
            .route("/jwks", get(keys::jwks))
            .route("/authorize", get(oauth::begin))
            .route(COMPLETION, post(signed_request))
            .route("/oauth/token", post(oauth::redeem))
            .route("/userinfo", get(oauth::userinfo).post(oauth::userinfo))
            .route(LOGIN, post(signed_request))
            .route(AUTHORIZE_KEY, post(signed_request))
            .route(ENROLL_KEY, post(signed_request))
            .route(REMOVE_KEY, post(signed_request))
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/health", get(|| async { "ready" }))
            .route("/ready", get(ready));
        if let Some(service) = &self.service {
            for route in service.extension_routes() {
                router = router.route(route.path, post(signed_request));
            }
        }
        router.with_state(self)
    }

    pub async fn reconcile_once(&self, idle: i64, expiry: i64) -> Result<(), Error> {
        let time = now();
        self.database.prune_nonces(time).await?;
        self.purge_oauth().await?;
        let client = self.database.connect().await?;
        // A cancelled signup may never be retried. Drop its expired applicant data.
        client
            .execute(
                "UPDATE signup_evaluation_slots SET did=NULL, ticket=NULL, expires_at=NULL
            WHERE expires_at<=clock_timestamp()",
                &[],
            )
            .await?;
        let mut unavailable = false;
        for row in client
            .query(
                "SELECT account_id FROM admin_transitions ORDER BY account_id",
                &[],
            )
            .await?
        {
            let account: String = row.get(0);
            match self.change_state(&account, None).await {
                Ok(()) | Err(Error::InProgress) => {}
                Err(_) => unavailable = true,
            }
        }
        if let Some(backend) = self.backend() {
            let idle_cut = time.saturating_sub(idle);
            let expiry_cut = time.saturating_sub(expiry);
            for row in client.query("SELECT e.did,o.operation_id::text FROM operations o JOIN enrollments e USING(enrollment_id)
                WHERE o.step NOT IN ('abandoned','completed') AND o.updated_at <= $1 AND (o.kind='remove' OR o.step='abandoning' OR o.updated_at <= $2)
                ORDER BY o.updated_at,o.operation_id",&[&idle_cut,&expiry_cut]).await?{
                let (did,id):(String,String)=(row.get(0),row.get(1));
                match self.database.lock(&did).await{
                    Ok(mut guard)=>{if guard.reconcile(&id,&backend,time,expiry).await.is_err(){unavailable=true;}},
                    Err(Error::InProgress)=>{},
                    Err(_)=>unavailable=true,
                }
            }
        }
        if unavailable {
            return Err(Error::UpstreamUnavailable);
        }
        Ok(())
    }
    async fn resume_signup(
        &self,
        guard: &mut Guard,
        name: Option<&str>,
        nonce: &Nonce<'_>,
        time: i64,
    ) -> Result<Option<Value>, Problem> {
        if guard.signup_retry(name).await?.is_none() {
            return Ok(None);
        }
        let op = guard
            .signup(name, None, self.service.is_some(), nonce, time)
            .await?;
        Ok(Some(self.result(guard, op, time).await?))
    }

    async fn register(
        &self,
        signed: &did_sig::Verified,
        nonce: &Nonce<'_>,
        time: i64,
    ) -> Result<Value, Problem> {
        if self.evaluator.is_some() && signed.body.get("admission").is_some() {
            return Err(Error::AdmissionInvalid.into());
        }
        let name = optional_string(&signed.body, "username")?;
        optional_string(&signed.body, "device_display_name")?;
        // Bound signup DB phases before opening a socket. Ordinary login, refresh
        // and other handlers never compete for these evaluation-mode permits.
        let _capacity = self
            .evaluator
            .as_ref()
            .map(|e| e.signup_capacity.try_acquire())
            .transpose()
            .map_err(|_| Error::UpstreamUnavailable)?;
        let mut guard = self.database.lock(&signed.canonical_did).await?;
        let backend = self.backend();
        if let Some(result) = self.resume_signup(&mut guard, name, nonce, time).await? {
            return Ok(result);
        }
        let override_keys = if self.config.admission.contains(&Mode::Issuer) {
            self.stored_keys().await?
        } else {
            None
        };
        let keys = override_keys.as_ref().unwrap_or(&self.admissions);
        let valid;
        let admission = match signed.body.get("admission") {
            Some(value)
                if value.get("type").and_then(Value::as_str) == Some("issuer")
                    && self.config.admission.contains(&Mode::Issuer) =>
            {
                let token = value
                    .get("token")
                    .and_then(Value::as_str)
                    .ok_or(Error::AdmissionInvalid)?;
                valid = issuer::verify(
                    token,
                    &keys.keys,
                    &self.issuer(),
                    &signed.did,
                    time,
                    self.max_admission_seconds,
                )
                .map_err(|_| Error::AdmissionInvalid)?;
                Admission::Issuer {
                    issuer: &valid.issuer,
                    jti: &valid.jti,
                    reference: valid.reference.as_deref(),
                    limit: keys.limits[&valid.issuer],
                }
            }
            Some(value)
                if self.config.admission.contains(&Mode::Approval)
                    && value.get("type").and_then(Value::as_str) == Some("approval")
                    && value.as_object().is_some_and(|v| v.len() == 1) =>
            {
                Admission::Approval
            }
            Some(_) if self.config.admission.is_empty() => {
                return Err(Error::AdmissionRequired.into());
            }
            Some(_) => return Err(Error::AdmissionInvalid.into()),
            None if let Some(evaluator) = &self.evaluator => {
                let ticket = guard.begin_evaluation().await?;
                drop(guard);
                let decision = evaluator
                    .evaluate(&self.issuer(), &signed.canonical_did)
                    .await;
                guard = self
                    .database
                    .complete_evaluation(&signed.canonical_did, &ticket)
                    .await?;
                if now() > nonce.retain_through {
                    return Err(did_sig::Error::SignatureExpired.into());
                }
                if let Some(result) = self.resume_signup(&mut guard, name, nonce, now()).await? {
                    return Ok(result);
                }
                decision?;
                Admission::Evaluation {
                    endpoint: evaluator.endpoint.as_str(),
                    time: now(),
                }
            }
            None if self.config.admission.contains(&Mode::Approval) => Admission::Approval,
            None if self.config.admission.contains(&Mode::Open) => Admission::Open,
            None => return Err(Error::AdmissionRequired.into()),
        };
        let generated;
        let mut username = name;
        if let Some(backend) = &backend {
            if username.is_none() {
                generated = format!(
                    "user-{}",
                    crate::storage::random_code()?.to_ascii_lowercase()
                );
                username = Some(&generated);
            }
            backend
                .available_username(username.expect("service name"))
                .await?;
        }
        let op = guard
            .signup(username, Some(&admission), backend.is_some(), nonce, time)
            .await?;
        self.result(&mut guard, op, time).await
    }
    async fn account_request(
        &self,
        path: &str,
        signed: &did_sig::Verified,
        nonce: &Nonce<'_>,
        time: i64,
    ) -> Result<Value, Problem> {
        let account = signed
            .body
            .get("account_id")
            .and_then(Value::as_str)
            .ok_or_else(Problem::invalid)?;
        match path {
            COMPLETION => self.complete(account, signed, nonce).await,
            DIRECT => self.direct(account, signed, nonce).await,
            AUTHORIZE_KEY => {
                let mut guard = self.database.lock(&signed.canonical_did).await?;
                let code = guard
                    .authorize_device(
                        account,
                        optional_string(&signed.body, "new_did")?,
                        optional_string(&signed.body, "device_display_name")?,
                        time + i64::from(self.enrollment_seconds),
                        nonce,
                    )
                    .await?;
                Ok(json!({"enrollment_code":code,"expires_in":self.enrollment_seconds}))
            }
            ENROLL_KEY => {
                let mut guard = self.database.lock(&signed.canonical_did).await?;
                let code = optional_string(&signed.body, "enrollment_code")?
                    .ok_or_else(Problem::invalid)?;
                let op = guard
                    .enroll_named(
                        account,
                        code,
                        optional_string(&signed.body, "device_display_name")?,
                        nonce,
                        time,
                    )
                    .await?;
                self.result(&mut guard, op, time).await
            }
            REMOVE_KEY => {
                let target =
                    optional_string(&signed.body, "remove_did")?.ok_or_else(Problem::invalid)?;
                let mut guard = self.database.lock(target).await?;
                let op = guard
                    .remove(account, &signed.canonical_did, nonce, time)
                    .await?;
                if let Some(backend) = self.backend() {
                    guard.finish(&op.id, &backend, time).await?;
                }
                Ok(json!({}))
            }
            LOGIN => {
                let backend = self.backend().ok_or(Error::InvalidRequest)?;
                let mut guard = self.database.login_guard(&signed.canonical_did).await?;
                let credentials = guard.renew(account, &backend, Some(nonce)).await?;
                let mut result = json!({"account_id":account});
                add_credential(&mut result, guard.service_user(account).await?, credentials);
                Ok(result)
            }
            _ => {
                let backend = self.backend().ok_or(Error::InvalidRequest)?;
                let route = backend
                    .service
                    .extension_routes()
                    .iter()
                    .find(|r| r.path == path)
                    .ok_or(Error::InvalidRequest)?;
                let mut guard = self.database.lock(&signed.canonical_did).await?;
                Ok(guard
                    .extension(
                        account,
                        &backend,
                        route,
                        &Value::Object(signed.body.clone()),
                        nonce,
                    )
                    .await?)
            }
        }
    }
    async fn result(
        &self,
        guard: &mut Guard,
        mut op: Operation,
        time: i64,
    ) -> Result<Value, Problem> {
        let mut result = json!({"account_id":op.account_id,"account_status":"active"});
        let backend = self.backend();
        if let Some(backend) = &backend
            && op.step != "completed"
        {
            op = guard.finish(&op.id, backend, time).await?;
        }
        if let Some(code) = self.pending_code(&op.account_id).await? {
            return Ok(
                json!({"account_id":op.account_id,"account_status":"pending","approval_code":code}),
            );
        }
        if let Some(backend) = backend {
            let credentials = guard.regenerate(&op.account_id, &backend).await?;
            add_credential(
                &mut result,
                op.service_user.ok_or(Error::Conflict)?,
                credentials,
            );
        } else {
            guard.active_enrollment(&op.account_id).await?;
        }
        Ok(result)
    }
}

fn validate_routes(routes: &[crate::integration::ExtensionRoute]) -> Result<(), &'static str> {
    let mut paths = std::collections::HashSet::from([
        REG,
        LOGIN,
        AUTHORIZE_KEY,
        ENROLL_KEY,
        REMOVE_KEY,
        "/did-root-auth/v1/token",
        "/did-root-auth/v1/authorize",
    ]);
    for route in routes {
        let suffix = route
            .path
            .strip_prefix("/did-root-auth/v1/")
            .ok_or("invalid integration route")?;
        if !suffix.split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        }) || route.request_type.is_empty()
            || !paths.insert(route.path)
        {
            return Err("invalid or colliding integration route");
        }
    }
    Ok(())
}

fn add_credential(result: &mut Value, user: String, cred: Credential) {
    result["user_id"] = json!(user);
    result["device_id"] = json!(cred.device.0);
    result["access_token"] = json!(cred.token);
    result["expires_in"] = json!(cred.expires_in);
}
fn optional_string<'a>(
    body: &'a serde_json::Map<String, Value>,
    name: &str,
) -> Result<Option<&'a str>, Problem> {
    body.get(name)
        .map(|v| {
            v.as_str()
                .filter(|s| !s.is_empty() && s.len() <= 255)
                .ok_or_else(Problem::invalid)
        })
        .transpose()
}
fn header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, Problem> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .map(|v| v.to_str().map_err(|_| Problem::invalid()))
        .transpose()?
        .unwrap_or("");
    if values.next().is_some() {
        return Err(Problem::invalid());
    }
    Ok(value)
}
async fn signed_request(
    State(provider): State<Arc<Provider>>,
    request: Request,
) -> Result<Response, Problem> {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path();
    let request_type = match path {
        REG => "RegisterRequest",
        DIRECT => "TokenRequest",
        COMPLETION => "AuthorizeRequest",
        LOGIN => "LoginRequest",
        AUTHORIZE_KEY => "KeyAuthorizationRequest",
        ENROLL_KEY => "KeyEnrollmentRequest",
        REMOVE_KEY => "KeyRemovalRequest",
        _ => {
            provider
                .service
                .as_ref()
                .and_then(|s| s.extension_routes().iter().find(|r| r.path == path))
                .ok_or_else(Problem::invalid)?
                .request_type
        }
    };
    let bytes = to_bytes(body, LIMIT)
        .await
        .map_err(|_| Problem::invalid())?;
    let time = now();
    let verified = did_sig::verify(
        &did_sig::Request {
            method: parts.method.as_str(),
            path,
            content_type: header(&parts.headers, "content-type")?,
            content_digest: header(&parts.headers, "content-digest")?,
            signature_input: header(&parts.headers, "signature-input")?,
            signature: header(&parts.headers, "signature")?,
            body: &bytes,
        },
        &did_sig::Policy {
            issuer: &provider.issuer(),
            request_type,
            now: time,
            skew_seconds: provider.skew,
        },
    )?;
    let nonce = Nonce {
        value: &verified.nonce,
        retain_through: verified
            .expires
            .checked_add(i64::from(provider.skew))
            .ok_or_else(Problem::invalid)?,
    };
    let result = match path {
        REG => provider.register(&verified, &nonce, time).await?,
        _ => {
            provider
                .account_request(path, &verified, &nonce, time)
                .await?
        }
    };
    Ok(([("cache-control", "no-store")], Json(result)).into_response())
}
async fn ready(State(provider): State<Arc<Provider>>) -> StatusCode {
    match provider.database.connect().await {
        Ok(client) if client.simple_query("SELECT 1").await.is_ok() => StatusCode::OK,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}
async fn discovery(State(provider): State<Arc<Provider>>) -> Json<Value> {
    let issuer = provider.issuer();
    let admissions = provider
        .config
        .admission
        .iter()
        .filter_map(|mode| match mode {
            Mode::Issuer => Some("issuer"),
            Mode::Approval => Some("approval"),
            Mode::Open | Mode::Evaluation => None,
        })
        .collect::<Vec<_>>();
    let mut metadata = json!({"issuer":issuer,"siwk_versions_supported":["1"],
        "authorization_endpoint":format!("{issuer}/authorize"),"token_endpoint":format!("{issuer}/oauth/token"),"userinfo_endpoint":format!("{issuer}/userinfo"),
        "backchannel_logout_supported":true,"backchannel_logout_session_supported":true,"authorization_response_iss_parameter_supported":true,"response_types_supported":["code"],"response_modes_supported":["query"],
        "grant_types_supported":["authorization_code"],"code_challenge_methods_supported":["S256"],"id_token_signing_alg_values_supported":["RS256","ES256"],
        "subject_types_supported":["pairwise","public"],"token_endpoint_auth_methods_supported":["private_key_jwt","client_secret_basic"],"token_endpoint_auth_signing_alg_values_supported":["RS256","ES256"],
        "scopes_supported":["openid","profile"],"siwk_authorize_endpoint":format!("{issuer}{COMPLETION}"),
        "jwks_uri":format!("{issuer}/jwks"),"siwk_token_endpoint":format!("{issuer}{DIRECT}"),
        "siwk_register_endpoint":format!("{issuer}{REG}"),
        "siwk_key_authorization_endpoint":format!("{issuer}{AUTHORIZE_KEY}"),"siwk_key_enrollment_endpoint":format!("{issuer}{ENROLL_KEY}"),"siwk_key_removal_endpoint":format!("{issuer}{REMOVE_KEY}"),
        "siwk_admission_types_supported":admissions});
    if let Some(service) = &provider.service {
        metadata["did_root_auth_login_endpoint"] = json!(format!("{issuer}{LOGIN}"));
        metadata["did_root_auth_integration_endpoints"] = json!(
            service
                .extension_routes()
                .iter()
                .map(|r| json!({"type":r.request_type,"url":format!("{issuer}{}",r.path)}))
                .collect::<Vec<_>>()
        );
    }
    if let Some(hook) = provider
        .service
        .as_ref()
        .and_then(|s| s.discovery(&provider.base_url))
        && let Some(extra) = hook.as_object()
    {
        for (key, value) in extra {
            metadata
                .as_object_mut()
                .unwrap()
                .entry(key)
                .or_insert(value.clone());
        }
    }
    Json(metadata)
}
pub async fn serve(
    service: Option<Arc<dyn Integration>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let provider = Provider::from_environment(service).await?;
    let addr: SocketAddr = env::var("DID_LOGIN_LISTEN")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()?;
    let public = tokio::net::TcpListener::bind(addr).await?;
    let admin = admin::listener(&provider).await?;
    let tick = number("DID_LOGIN_RECONCILE_TICK", 60, 1, 86400)?;
    let idle = number("DID_LOGIN_RECONCILE_IDLE", 900, 0, 604800)?;
    let expiry = number("DID_LOGIN_ABANDON_AFTER", 86400, 1, 2592000)?;
    logout::start(provider.clone());
    let worker = provider.clone();
    tokio::spawn(async move {
        let mut schedule = tokio::time::interval(Duration::from_secs(tick));
        loop {
            schedule.tick().await;
            if worker.reconcile_once(idle, expiry).await.is_err() {
                eprintln!("reconciliation will retry");
            }
        }
    });
    if let Some(admin) = admin {
        tokio::try_join!(
            axum::serve(public, provider.clone().router()).into_future(),
            axum::serve(admin, admin::router(provider)).into_future()
        )?;
    } else {
        axum::serve(public, provider.router()).await?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::integration::ExtensionRoute;
    #[test]
    fn p5_extension_collision() {
        for path in [
            REG,
            LOGIN,
            AUTHORIZE_KEY,
            REMOVE_KEY,
            "/did-root-auth/v1/token",
            "/did-root-auth/v1/../other",
            "/outside",
        ] {
            assert!(
                validate_routes(&[ExtensionRoute {
                    path,
                    request_type: "CustomRequest"
                }])
                .is_err()
            );
        }
        assert!(
            validate_routes(&[ExtensionRoute {
                path: "/did-root-auth/v1/inspect",
                request_type: "InspectRequest"
            }])
            .is_ok()
        );
    }
}
