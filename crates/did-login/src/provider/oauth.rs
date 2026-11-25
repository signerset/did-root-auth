use super::*;
use crate::{oidc::code_verifier_digest, storage::random_code};
use axum::{extract::RawQuery, response::Html};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use jsonwebtoken::{DecodingKey, Validation, decode, decode_header};
use subtle::ConstantTimeEq;
use tokio_postgres::Transaction;

const ASSERTION: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
fn invalid_client() -> Problem {
    Problem::new(401, "invalid_client")
}
fn invalid_grant() -> Problem {
    Problem::new(400, "invalid_grant")
}
type Params = HashMap<String, String>;
fn parameters(bytes: &[u8]) -> Result<Params, Problem> {
    let mut map = Params::new();
    for (k, v) in url::form_urlencoded::parse(bytes) {
        if map.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err(Problem::invalid());
        }
    }
    Ok(map)
}
fn field<'a>(p: &'a Params, k: &str) -> &'a str {
    p.get(k).map(String::as_str).unwrap_or("")
}
fn response(value: Value) -> Response {
    (
        [("cache-control", "no-store"), ("pragma", "no-cache")],
        Json(value),
    )
        .into_response()
}
fn response_uri(
    raw: &str,
    param: &str,
    value: &str,
    state: Option<&str>,
    issuer: &str,
) -> Result<Url, Problem> {
    let mut uri = Url::parse(raw).map_err(|_| Problem::invalid())?;
    {
        let mut pairs = uri.query_pairs_mut();
        pairs.append_pair(param, value).append_pair("iss", issuer);
        if let Some(state) = state {
            pairs.append_pair("state", state);
        }
    }
    Ok(uri)
}
fn json_requested(headers: &HeaderMap) -> Result<bool, Problem> {
    let accept = header(headers, "accept")?;
    let mut json = false;
    for item in accept.split(',') {
        let mut parts = item.trim().split(';');
        let media = parts.next().unwrap_or("").trim();
        if parts.any(|part| {
            part.trim()
                .strip_prefix("q=")
                .is_some_and(|q| q.parse::<f32>().unwrap_or(0.) <= 0.)
        }) {
            continue;
        }
        if media.eq_ignore_ascii_case("text/html") {
            return Ok(false);
        }
        json |= media.eq_ignore_ascii_case("application/json");
    }
    Ok(json)
}
pub(super) async fn begin(
    State(provider): State<Arc<Provider>>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    provider.limit()?;
    let p = parameters(raw.as_deref().unwrap_or("").as_bytes())?;
    let mut conn = provider.database.connect().await?;
    let tx = conn.transaction().await.map_err(Error::from)?;
    let client = clients::registered(&tx, field(&p, "client_id"))
        .await
        .map_err(|e| {
            if e.code == "client_unknown" {
                Problem::invalid()
            } else {
                e
            }
        })?;
    let redirect = field(&p, "redirect_uri");
    if !client.reg.authorization_code || !client.reg.redirect_uris.iter().any(|s| s == redirect) {
        return Err(Problem::invalid());
    }
    let scopes = field(&p, "scope")
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    let challenge = field(&p, "code_challenge");
    let prompts = field(&p, "prompt")
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    let invalid = if field(&p, "response_type") != "code" {
        Some("unsupported_response_type")
    } else if !scopes.contains(&"openid") {
        Some("invalid_scope")
    } else if field(&p, "code_challenge_method") != "S256"
        || URL_SAFE_NO_PAD
            .decode(challenge)
            .map_or(true, |s| s.len() != 32)
        || p.get("max_age").is_some_and(|s| s.parse::<u64>().is_err())
        || p.get("response_mode").is_some_and(|s| s != "query")
        || p.contains_key("request")
        || p.contains_key("request_uri")
        || prompts.contains(&"none") && prompts.len() != 1
    {
        Some("invalid_request")
    } else if prompts.contains(&"none") {
        Some("login_required")
    } else {
        None
    };
    if let Some(reason) = invalid {
        let uri = response_uri(
            redirect,
            "error",
            reason,
            p.get("state").map(String::as_str),
            &provider.issuer(),
        )?;
        return Ok((
            StatusCode::FOUND,
            [("location", uri.as_str()), ("cache-control", "no-store")],
        )
            .into_response());
    }
    if !json_requested(&headers)? {
        return Ok(([("cache-control","no-store")],Html("<!doctype html><title>Sign in with your key</title><p>Open your app and start sign-in from there to use your enrolled device key.</p>")).into_response());
    }
    let id = random_code()?;
    let expires = now() + provider.request_seconds;
    let profile = scopes.contains(&"profile");
    tx.execute("INSERT INTO oidc_requests(request_hash,client_instance,redirect_uri,state,nonce,profile,challenge,expires_at) VALUES ($1,$2::text::uuid,$3,$4,$5,$6,$7,$8)",&[&code_verifier_digest(&id),&client.instance,&redirect,&p.get("state"),&p.get("nonce"),&profile,&challenge,&expires]).await.map_err(Error::from)?;
    tx.commit().await.map_err(Error::from)?;
    Ok(response(
        json!({"issuer":provider.issuer(),"client_id":client.reg.client_id,"request_id":id,"expires_in":provider.request_seconds}),
    ))
}
impl Provider {
    pub(super) async fn complete(
        &self,
        account: &str,
        signed: &did_sig::Verified,
        nonce: &Nonce<'_>,
    ) -> Result<Value, Problem> {
        let id = optional_string(&signed.body, "request_id")?.ok_or_else(Problem::invalid)?;
        let mut guard = self.database.login_guard(&signed.canonical_did).await?;
        let tx = guard.client.transaction().await.map_err(Error::from)?;
        let identity = tokens::eligible(&tx, account, &signed.canonical_did).await?;
        let code = random_code()?;
        nonce.claim(&tx, &signed.canonical_did).await?;
        let row=tx.query_opt("UPDATE oidc_requests SET code_hash=$2,code_exp=$3,enrollment_id=$4::text::uuid,auth_time=$5 WHERE request_hash=$1 AND code_hash IS NULL AND expires_at>$6 RETURNING redirect_uri,state",&[&code_verifier_digest(id),&code_verifier_digest(&code),&(now()+self.code_seconds),&identity.enrollment,&signed.created,&now()]).await.map_err(Error::from)?.ok_or(Problem::new(403,"authorization_request_invalid"))?;
        let uri = response_uri(row.get(0), "code", &code, row.get(1), &self.issuer())?;
        tx.commit().await.map_err(Error::from)?;
        Ok(json!({"redirect_to":uri.as_str()}))
    }
}
#[derive(Deserialize)]
struct Assertion {
    aud: Value,
    iss: String,
    sub: String,
    exp: i64,
    jti: String,
}
fn basic_component(raw: &str) -> Result<String, Problem> {
    let mut pairs = url::form_urlencoded::parse(raw.as_bytes());
    // OAuth Basic encodes each part before joining them with a colon.
    let (key, value) = pairs.next().ok_or_else(invalid_client)?;
    if !value.is_empty() || raw.contains(['&', '=']) || pairs.next().is_some() {
        return Err(invalid_client());
    }
    Ok(key.into_owned())
}
async fn authenticate(
    tx: &Transaction<'_>,
    headers: &HeaderMap,
    p: &Params,
    issuer: &str,
) -> Result<clients::Service, Problem> {
    let auth = header(headers, "authorization")?;
    let assertion = p.get("client_assertion");
    let mut secret = None;
    let id = if !auth.is_empty() {
        if assertion.is_some()
            || p.contains_key("client_assertion_type")
            || p.contains_key("client_secret")
        {
            return Err(invalid_client());
        }
        let (scheme, encoded) = auth.split_once(' ').ok_or_else(invalid_client)?;
        if !scheme.eq_ignore_ascii_case("Basic") {
            return Err(invalid_client());
        }
        let decoded = String::from_utf8(STANDARD.decode(encoded).map_err(|_| invalid_client())?)
            .map_err(|_| invalid_client())?;
        let (id, value) = decoded.split_once(':').ok_or_else(invalid_client)?;
        secret = Some(basic_component(value)?);
        basic_component(id)?
    } else {
        if assertion.is_none()
            || field(p, "client_assertion_type") != ASSERTION
            || p.contains_key("client_secret")
        {
            return Err(invalid_client());
        }
        field(p, "client_id").to_owned()
    };
    if p.get("client_id").is_some_and(|param| param != &id) {
        return Err(invalid_client());
    }
    let client = clients::registered(tx, &id).await.map_err(|e| {
        if e.code == "client_unknown" {
            invalid_client()
        } else {
            e
        }
    })?;
    if !client.reg.authorization_code {
        return Err(invalid_client());
    }
    match client.reg.token_endpoint_auth_method.as_deref() {
        Some("client_secret_basic") => {
            let hash = code_verifier_digest(secret.as_deref().ok_or_else(invalid_client)?);
            if !client
                .secret_hash
                .as_deref()
                .is_some_and(|saved| bool::from(hash.as_bytes().ct_eq(saved.as_bytes())))
            {
                return Err(invalid_client());
            }
        }
        Some("private_key_jwt") => {
            let token = assertion.ok_or_else(invalid_client)?;
            let h = decode_header(token).map_err(|_| invalid_client())?;
            if !matches!(h.alg, Algorithm::RS256 | Algorithm::ES256) {
                return Err(invalid_client());
            }
            let set = client.reg.jwks.as_ref().ok_or_else(invalid_client)?;
            let mut choices = set.keys.iter().filter(|k| {
                h.kid
                    .as_ref()
                    .is_none_or(|kid| k.common.key_id.as_ref() == Some(kid))
            });
            let jwk = choices.next().ok_or_else(invalid_client)?;
            if choices.next().is_some()
                || jwk
                    .common
                    .key_algorithm
                    .is_some_and(|alg| alg.to_string() != format!("{:?}", h.alg))
            {
                return Err(invalid_client());
            }
            let mut validation = Validation::new(h.alg);
            validation.leeway = 0;
            validation.validate_nbf = true;
            validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
            validation.set_issuer(&[&id]);
            validation.set_audience(&[issuer]);
            let claims = decode::<Assertion>(
                token,
                &DecodingKey::from_jwk(jwk).map_err(|_| invalid_client())?,
                &validation,
            )
            .map_err(|_| invalid_client())?
            .claims;
            // RFC 10070 requires the authorization server issuer as the sole audience.
            if !(claims.aud == issuer || claims.aud == json!([issuer]))
                || claims.iss != id
                || claims.sub != id
                || claims.jti.is_empty()
                || claims.jti.len() > 255
                || claims.exp <= now()
                || claims.exp > now() + 600
            {
                return Err(invalid_client());
            }
            let inserted=tx.execute("INSERT INTO oidc_assertions VALUES ($1::text::uuid,$2,$3) ON CONFLICT DO NOTHING",&[&client.instance,&claims.jti,&claims.exp]).await.map_err(Error::from)?;
            if inserted != 1 {
                return Err(invalid_client());
            }
        }
        _ => return Err(invalid_client()),
    }
    Ok(client)
}
pub(super) async fn redeem(
    State(provider): State<Arc<Provider>>,
    request: Request,
) -> Result<Response, Problem> {
    provider.limit()?;
    let (parts, body) = request.into_parts();
    if header(&parts.headers, "content-type")?.split(';').next()
        != Some("application/x-www-form-urlencoded")
    {
        return Err(Problem::invalid());
    }
    let p = parameters(
        &to_bytes(body, LIMIT)
            .await
            .map_err(|_| Problem::invalid())?,
    )?;
    if field(&p, "grant_type") != "authorization_code" {
        return Err(Problem::new(400, "unsupported_grant_type"));
    }
    let mut conn = provider.database.connect().await?;
    let tx = conn.transaction().await.map_err(Error::from)?;
    let client = authenticate(&tx, &parts.headers, &p, &provider.issuer()).await?;
    let verifier = field(&p, "code_verifier");
    if !(43..=128).contains(&verifier.len())
        || !verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
    {
        return Err(invalid_grant());
    }
    let row=tx.query_opt("DELETE FROM oidc_requests r USING enrollments e WHERE r.code_hash=$1 AND r.client_instance=$2::text::uuid AND r.redirect_uri=$3 AND r.challenge=$4 AND r.code_exp>$5 AND e.enrollment_id=r.enrollment_id RETURNING e.account_id,e.did,r.enrollment_id::text,r.nonce,r.profile,r.auth_time",&[&code_verifier_digest(field(&p,"code")),&client.instance,&field(&p,"redirect_uri"),&code_verifier_digest(verifier),&now()]).await.map_err(Error::from)?.ok_or_else(invalid_grant)?;
    let account: &str = row.get(0);
    let identity = tokens::eligible(&tx, account, row.get(1))
        .await
        .map_err(|e| {
            if e.status == StatusCode::FORBIDDEN {
                invalid_grant()
            } else {
                e
            }
        })?;
    if identity.enrollment != row.get::<_, &str>(2) {
        return Err(invalid_grant());
    }
    let claims = provider
        .claims(
            &tx,
            &client,
            tokens::Grant {
                account,
                identity: &identity,
                auth_time: row.get(5),
                nonce: row.get(3),
                profile: row.get(4),
            },
        )
        .await?;
    let token = provider
        .keys
        .sign(&tx, &client.reg.algorithm, "JWT", &claims)
        .await?;
    let access = provider.userinfo_credential(&tx, &client, &claims).await?;
    tx.commit().await.map_err(Error::from)?;
    Ok(response(
        json!({"id_token":token,"access_token":access,"token_type":"Bearer","expires_in":client.reg.token_lifetime}),
    ))
}
pub(super) async fn userinfo(
    State(provider): State<Arc<Provider>>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let denied = || Problem::new(401, "invalid_token");
    let bearer = header(&headers, "authorization")?
        .strip_prefix("Bearer ")
        .filter(|v| !v.is_empty())
        .ok_or_else(denied)?;
    let row = provider
        .database
        .connect()
        .await?
        .query_opt(
            "SELECT claims FROM oidc_userinfo WHERE token_hash=$1 AND expires_at>$2",
            &[&code_verifier_digest(bearer), &now()],
        )
        .await
        .map_err(Error::from)?
        .ok_or_else(denied)?;
    Ok(response(row.get(0)))
}

impl Provider {
    async fn userinfo_credential(
        &self,
        tx: &Transaction<'_>,
        client: &clients::Service,
        claims: &Value,
    ) -> Result<String, Problem> {
        let mut access_claims = claims.clone();
        access_claims["jti"] = json!(random_code()?);
        let access = self
            .keys
            .sign(tx, &client.reg.algorithm, "at+jwt", &access_claims)
            .await?;
        let exp = claims["exp"].as_i64().ok_or(Error::Database)?;
        tx.execute(
            "INSERT INTO oidc_userinfo VALUES ($1,$2::text::uuid,$3,$4)",
            &[
                &code_verifier_digest(&access),
                &client.instance,
                &claims,
                &exp,
            ],
        )
        .await
        .map_err(Error::from)?;
        Ok(access)
    }
}
