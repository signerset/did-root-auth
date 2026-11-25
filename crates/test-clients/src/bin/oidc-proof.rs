//! P2B only. Accounts, enrollment, registration, nonces and grants are disposable.
use axum::{
    Form, Json, Router,
    body::Bytes,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use did_login::oidc::{TokenSigner, code_verifier_digest, derive_subject};
use did_sig::{Policy, PublicKey, Request};
use openidconnect::{PkceCodeChallenge, PkceCodeVerifier};
use rand::{RngCore, rngs::OsRng};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use url::Url;

const AUTHORIZE: &str = "/did-root-auth/v1/authorize";
#[derive(Deserialize)]
struct Fixture {
    issuer: String,
    client_id: String,
    secret: String,
    redirect: String,
    devices: Vec<String>,
    account_id: String,
    subject_secret: String,
    jwk: Value,
}
struct Peer {
    config: Fixture,
    signer: TokenSigner,
    subjects: HashMap<String, String>,
    enrollments: HashMap<String, String>,
    store: Mutex<Store>,
}
#[derive(Default)]
struct Store {
    pending: HashMap<String, Pending>,
    codes: HashMap<String, Grant>,
    nonces: HashMap<(String, String), i64>,
    access: HashMap<String, (i64, Value)>,
}
struct Pending {
    expiry: i64,
    challenge: String,
    state: Option<String>,
    nonce: Option<String>,
    profile: bool,
}
struct Grant {
    expiry: i64,
    challenge: String,
    claims: Value,
}
type App = Arc<Peer>;
type Params = Vec<(String, String)>;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
fn random() -> String {
    let mut b = [0; 32];
    OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}
fn error(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({"error":code}))).into_response()
}
fn checked(values: Params) -> Option<HashMap<String, String>> {
    let mut map = HashMap::new();
    for (k, v) in values {
        if map.insert(k, v).is_some() {
            return None;
        }
    }
    Some(map)
}
fn redirect(url: Url) -> Response {
    (StatusCode::FOUND, [("location", url.as_str())]).into_response()
}
fn get_header<'a>(h: &'a HeaderMap, k: &str) -> &'a str {
    h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("")
}
fn oauth_json(value: Value) -> Response {
    (
        [("cache-control", "no-store"), ("pragma", "no-cache")],
        Json(value),
    )
        .into_response()
}

async fn metadata(State(app): State<App>) -> Json<Value> {
    let iss = &app.config.issuer;
    Json(
        json!({"issuer":iss,"authorization_endpoint":format!("{iss}/authorize"),"token_endpoint":format!("{iss}/oauth/token"),
        "jwks_uri":format!("{iss}/jwks"),"userinfo_endpoint":format!("{iss}/userinfo"),"response_types_supported":["code"],
        "grant_types_supported":["authorization_code"],"subject_types_supported":["pairwise"],
        "id_token_signing_alg_values_supported":["RS256"],"token_endpoint_auth_methods_supported":["client_secret_basic"],
        "code_challenge_methods_supported":["S256"],"scopes_supported":["openid","profile"],
        "authorization_response_iss_parameter_supported":true,"siwk_authorize_endpoint":format!("{iss}{AUTHORIZE}")}),
    )
}

async fn begin(State(app): State<App>, Query(p): Query<Params>, headers: HeaderMap) -> Response {
    let Some(p) = checked(p) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let value = |k: &str| p.get(k).map(String::as_str).unwrap_or("");
    if value("client_id") != app.config.client_id || value("redirect_uri") != app.config.redirect {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let scopes: HashSet<_> = value("scope").split_ascii_whitespace().collect();
    let challenge = value("code_challenge");
    let failure = if value("response_type") != "code" {
        Some("unsupported_response_type")
    } else if !scopes.contains("openid") {
        Some("invalid_scope")
    } else if value("code_challenge_method") != "S256"
        || URL_SAFE_NO_PAD
            .decode(challenge)
            .map_or(true, |b| b.len() != 32)
    {
        Some("invalid_request")
    } else if value("prompt")
        .split_ascii_whitespace()
        .any(|p| p == "none")
    {
        Some("login_required")
    } else {
        None
    };
    if let Some(failure) = failure {
        let mut url = Url::parse(&app.config.redirect).unwrap();
        url.query_pairs_mut()
            .append_pair("error", failure)
            .append_pair("iss", &app.config.issuer);
        if let Some(state) = p.get("state") {
            url.query_pairs_mut().append_pair("state", state);
        }
        return redirect(url);
    }
    let media: Vec<_> = get_header(&headers, "accept")
        .split(',')
        .map(|item| item.split(';').next().unwrap_or("").trim())
        .collect();
    if !media.contains(&"application/json") || media.contains(&"text/html") {
        return "Open this service from your key-signing app.".into_response();
    }
    let request_id = random();
    let pending = Pending {
        expiry: now() + 120,
        challenge: challenge.into(),
        state: p.get("state").cloned(),
        nonce: p.get("nonce").cloned(),
        profile: scopes.contains("profile"),
    };
    app.store
        .lock()
        .unwrap()
        .pending
        .insert(request_id.clone(), pending);
    ([("content-type","application/json"),("cache-control","no-store")],
        json!({"issuer":app.config.issuer,"client_id":app.config.client_id,"request_id":request_id,"expires_in":120}).to_string()).into_response()
}

async fn complete(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let time = now();
    let policy = Policy {
        issuer: &app.config.issuer,
        request_type: "AuthorizeRequest",
        now: time,
        skew_seconds: 30,
    };
    let read = |k| get_header(&headers, k);
    let req = Request {
        method: "POST",
        path: AUTHORIZE,
        content_type: read("content-type"),
        content_digest: read("content-digest"),
        signature_input: read("signature-input"),
        signature: read("signature"),
        body: &body,
    };
    let signed = match did_sig::verify(&req, &policy) {
        Ok(ok) => ok,
        Err(e) => {
            use did_sig::Error::*;
            let status = match e {
                InvalidRequest => StatusCode::BAD_REQUEST,
                AudienceMismatch | IdentityMismatch => StatusCode::FORBIDDEN,
                _ => StatusCode::UNAUTHORIZED,
            };
            return error(status, e.code());
        }
    };
    let Some(sid) = app
        .enrollments
        .get(&signed.canonical_did)
        .filter(|_| signed.body["account_id"].as_str() == Some(&app.config.account_id))
    else {
        return error(StatusCode::FORBIDDEN, "key_not_enrolled");
    };
    let Some(request_id) = signed.body.get("request_id").and_then(Value::as_str) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let mut store = app.store.lock().unwrap();
    if !store
        .pending
        .get(request_id)
        .is_some_and(|p| p.expiry > time)
    {
        return error(StatusCode::FORBIDDEN, "authorization_request_invalid");
    }
    store.nonces.retain(|_, expiry| *expiry >= time);
    let std::collections::hash_map::Entry::Vacant(nonce) =
        store.nonces.entry((signed.canonical_did, signed.nonce))
    else {
        return error(StatusCode::UNAUTHORIZED, "replay");
    };
    nonce.insert(signed.expires + 30);
    let pending = store.pending.remove(request_id).unwrap();
    let mut claims = json!({"iss":app.config.issuer,"aud":app.config.client_id,"sub":app.subjects[&app.config.account_id],
        "sid":sid,"auth_time":signed.created,"amr":["pop"]});
    if let Some(nonce) = pending.nonce {
        claims["nonce"] = json!(nonce);
    }
    if pending.profile {
        claims["preferred_username"] = json!("proof-user");
    }
    let code = random();
    store.codes.insert(
        code_verifier_digest(&code),
        Grant {
            expiry: time + 60,
            challenge: pending.challenge,
            claims,
        },
    );
    let mut callback = Url::parse(&app.config.redirect).unwrap();
    callback
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("iss", &app.config.issuer);
    if let Some(state) = pending.state {
        callback.query_pairs_mut().append_pair("state", &state);
    }
    oauth_json(json!({"redirect_to":callback.as_str()}))
}

async fn redeem(
    State(app): State<App>,
    headers: HeaderMap,
    Form(params): Form<Params>,
) -> Response {
    let Some(p) = checked(params) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if p.get("grant_type").map(String::as_str) != Some("authorization_code") {
        return error(StatusCode::BAD_REQUEST, "unsupported_grant_type");
    }
    let required = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", app.config.client_id, app.config.secret))
    );
    if get_header(&headers, "authorization") != required {
        return error(StatusCode::UNAUTHORIZED, "invalid_client");
    }
    let (Some(code), Some(verifier)) = (p.get("code"), p.get("code_verifier")) else {
        return error(StatusCode::BAD_REQUEST, "invalid_grant");
    };
    if !(43..=128).contains(&verifier.len())
        || !verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
    {
        return error(StatusCode::BAD_REQUEST, "invalid_grant");
    }
    let challenge =
        PkceCodeChallenge::from_code_verifier_sha256(&PkceCodeVerifier::new(verifier.clone()));
    let digest = code_verifier_digest(code);
    let time = now();
    let mut store = app.store.lock().unwrap();
    if !store.codes.get(&digest).is_some_and(|g| {
        g.expiry > time
            && g.challenge == challenge.as_str()
            && p.get("redirect_uri") == Some(&app.config.redirect)
    }) {
        return error(StatusCode::BAD_REQUEST, "invalid_grant");
    }
    let mut claims = store.codes.remove(&digest).unwrap().claims;
    claims["iat"] = json!(time);
    claims["exp"] = json!(time + 300);
    claims["jti"] = json!(random());
    let Ok(id_token) = app.signer.id_token(&claims) else {
        return error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    };
    let mut access_claims = claims.clone();
    // The proof runner compares digests across the two real broker redemptions.
    // Emit no raw session identifiers, subjects, or credentials.
    println!(
        "P2B issued {} {}",
        code_verifier_digest(claims["sub"].as_str().unwrap()),
        code_verifier_digest(claims["sid"].as_str().unwrap())
    );
    access_claims["jti"] = json!(random());
    let Ok(access) = app.signer.userinfo_token(&access_claims) else {
        return error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    };
    store
        .access
        .insert(code_verifier_digest(&access), (time + 300, claims));
    oauth_json(
        json!({"id_token":id_token,"access_token":access,"token_type":"Bearer","expires_in":300}),
    )
}

async fn userinfo(State(app): State<App>, headers: HeaderMap) -> Response {
    let token = get_header(&headers, "authorization")
        .strip_prefix("Bearer ")
        .unwrap_or("");
    let store = app.store.lock().unwrap();
    match store.access.get(&code_verifier_digest(token)) {
        Some((expires, claims)) if *expires > now() => oauth_json(claims.clone()),
        _ => error(StatusCode::UNAUTHORIZED, "invalid_token"),
    }
}

#[tokio::main]
async fn main() {
    let directory = std::path::PathBuf::from(
        std::env::args_os()
            .nth(1)
            .expect("fixture directory required"),
    );
    let config: Fixture = serde_json::from_slice(&fs::read(directory.join("peer.json")).unwrap())
        .expect("invalid fixture configuration");
    let secret: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&config.subject_secret)
        .unwrap()
        .try_into()
        .unwrap();
    let sector = Url::parse(&config.redirect).unwrap();
    let subject = derive_subject(
        &secret,
        &config.account_id,
        Some(sector.host_str().unwrap()),
    );
    let accounts = HashMap::from([(config.account_id.clone(), subject)]);
    let enrollments = config
        .devices
        .iter()
        .map(|d| (PublicKey::from_did(d).unwrap().canonical_did(), random()))
        .collect();
    let signer = TokenSigner::rsa("proof-rsa", &fs::read(directory.join("id.pem")).unwrap())
        .expect("invalid fixture key");
    let state = Arc::new(Peer {
        config,
        signer,
        subjects: accounts,
        enrollments,
        store: Mutex::default(),
    });
    let routes = Router::new()
        .route("/.well-known/openid-configuration", get(metadata))
        .route(
            "/jwks",
            get(|State(a): State<App>| async move { Json(json!({"keys":[a.config.jwk]})) }),
        )
        .route("/authorize", get(begin))
        .route(AUTHORIZE, post(complete))
        .route("/oauth/token", post(redeem))
        .route("/userinfo", get(userinfo))
        .with_state(state);
    axum::serve(
        tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap(),
        routes,
    )
    .await
    .unwrap();
}
