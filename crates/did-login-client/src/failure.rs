use reqwest::Response;
use serde_json::Value;
use std::{
    error::Error as StdError,
    time::{Duration, SystemTime},
};

/// A platform signer's outcome while reading the public key or signing a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerError {
    Unavailable,
    Cancelled,
    Misconfigured,
    Failed,
}

impl std::fmt::Display for SignerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "device signer unavailable",
            Self::Cancelled => "user cancelled the signing operation",
            Self::Misconfigured => "invalid device signer configuration or output",
            Self::Failed => "device signer failed",
        })
    }
}
impl StdError for SignerError {}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidConfiguration,
    InvalidResponse,
    UntrustedDestination,
    Signer(SignerError),
    RandomUnavailable,
    Network,
    Database,
    BrowserRequired,
    RedirectLimit,
    CallbackMismatch,
    Http(Failure),
    SignupClosed { retry_after: Option<Duration> },
    OperationInProgress { retry_after: Option<Duration> },
    UpstreamUnavailable { retry_after: Option<Duration> },
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http(failure) => {
                if let Some(status) = failure.http_status {
                    write!(f, "HTTP {status} ")?;
                }
                write!(f, "{:?}", failure.kind)?;
                if let Some(code) = &failure.code {
                    write!(f, " ({code})")?;
                }
                Ok(())
            }
            Self::Signer(reason) => write!(f, "{reason}"),
            _ => write!(f, "{self:?}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<reqwest::Error> for Error {
    fn from(error: reqwest::Error) -> Self {
        Self::from_transport(&error)
    }
}

impl Error {
    pub fn from_transport(error: &reqwest::Error) -> Self {
        if error.is_builder() {
            return Self::InvalidConfiguration;
        }
        if error.is_decode() {
            return Self::InvalidResponse;
        }
        // Rustls certificate errors can be nested in an io::Error by the connector.
        let mut cause = error.source();
        while let Some(e) = cause {
            if matches!(
                e.downcast_ref::<rustls::Error>(),
                Some(
                    rustls::Error::InvalidCertificate(_)
                        | rustls::Error::NoCertificatesPresented
                        | rustls::Error::UnsupportedNameType
                )
            ) {
                return Self::UntrustedDestination;
            }
            cause = match e
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::get_ref)
            {
                Some(inner) => Some(inner),
                None => e.source(),
            };
        }
        Self::Network
    }
}
impl From<SignerError> for Error {
    fn from(reason: SignerError) -> Self {
        Self::Signer(reason)
    }
}

impl From<rand::Error> for Error {
    fn from(_: rand::Error) -> Self {
        Self::RandomUnavailable
    }
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Database
    }
}
fn retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return Some(Duration::from_secs(value.parse().unwrap_or(u64::MAX)));
    }
    Some(
        httpdate::parse_http_date(value)
            .ok()?
            .duration_since(now)
            .unwrap_or_default(),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    TemporarilyUnavailable,
    RefusedForNow,
    Refused,
    Misconfigured,
    LocalStorage,
    SignerUnavailable,
    SignerCancelled,
    SignerFailed,
    RandomUnavailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub kind: FailureKind,
    pub http_status: Option<u16>,
    pub retry_after: Option<Duration>,
    pub code: Option<String>,
}

impl Failure {
    pub fn local(kind: FailureKind) -> Self {
        Self {
            kind,
            http_status: None,
            retry_after: None,
            code: None,
        }
    }

    /// A checked OAuth callback carries an error code but no HTTP error status.
    pub fn oauth(code: &str) -> Self {
        let code = safe_code(code);
        Self {
            code: code.map(str::to_owned),
            ..Self::local(oauth_kind(code))
        }
    }
}

impl Error {
    pub fn failure(&self) -> Failure {
        use FailureKind::*;
        let (status, code, delay) = match self {
            Self::Http(failure) => return failure.clone(),
            Self::SignupClosed { retry_after } => (403, "signup_closed", retry_after),
            Self::OperationInProgress { retry_after } => {
                (409, "operation_in_progress", retry_after)
            }
            Self::UpstreamUnavailable { retry_after } => (503, "upstream_unavailable", retry_after),
            Self::Network => return Failure::local(TemporarilyUnavailable),
            Self::Signer(SignerError::Unavailable) => return Failure::local(SignerUnavailable),
            Self::Signer(SignerError::Cancelled) => return Failure::local(SignerCancelled),
            Self::Signer(SignerError::Failed) => return Failure::local(SignerFailed),
            Self::RandomUnavailable => return Failure::local(RandomUnavailable),
            Self::Database => return Failure::local(LocalStorage),
            Self::Signer(SignerError::Misconfigured)
            | Self::InvalidConfiguration
            | Self::InvalidResponse
            | Self::UntrustedDestination
            | Self::BrowserRequired
            | Self::RedirectLimit
            | Self::CallbackMismatch => return Failure::local(Misconfigured),
        };
        Failure {
            kind: RefusedForNow,
            http_status: Some(status),
            code: Some(code.into()),
            retry_after: *delay,
        }
    }
}

fn safe_code(code: &str) -> Option<&str> {
    (!code.is_empty()
        && code.len() <= 64
        && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
    .then_some(code)
}

fn oauth_kind(code: Option<&str>) -> FailureKind {
    match code {
        Some("temporarily_unavailable" | "server_error") => FailureKind::TemporarilyUnavailable,
        Some(
            "access_denied"
            | "invalid_grant"
            | "invalid_token"
            | "login_required"
            | "consent_required"
            | "interaction_required"
            | "account_selection_required",
        ) => FailureKind::Refused,
        _ => FailureKind::Misconfigured,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Endpoint {
    Signup,
    Provider,
    Service,
}

fn response_error(
    status: u16,
    retry_after: Option<Duration>,
    code: Option<&str>,
    endpoint: Endpoint,
) -> Error {
    let code = code.and_then(safe_code);
    use FailureKind::*;
    let kind = match (status, code) {
        (403, Some("signup_closed")) if endpoint == Endpoint::Signup => {
            return Error::SignupClosed { retry_after };
        }
        (409, Some("operation_in_progress")) if endpoint != Endpoint::Service => {
            return Error::OperationInProgress { retry_after };
        }
        (503, Some("upstream_unavailable")) if endpoint == Endpoint::Signup => {
            return Error::UpstreamUnavailable { retry_after };
        }
        (429 | 500..=599, _) => TemporarilyUnavailable,
        (
            401,
            Some(
                "signature_missing" | "signature_invalid" | "signature_expired" | "digest_mismatch"
                | "algorithm_mismatch" | "replay",
            ),
        )
        | (402, Some("payment_required"))
        | (
            403,
            Some(
                "identity_mismatch"
                | "key_not_enrolled"
                | "enrollment_code_invalid"
                | "authorization_request_invalid"
                | "admission_invalid"
                | "account_locked"
                | "account_pending"
                | "account_deactivated",
            ),
        )
        | (
            409,
            Some(
                "key_already_enrolled"
                | "account_id_reserved"
                | "username_taken"
                | "operation_conflict",
            ),
        ) if endpoint != Endpoint::Service => Refused,
        (400 | 401 | 403, _) if endpoint == Endpoint::Service => oauth_kind(code),
        _ => Misconfigured,
    };
    Error::Http(Failure {
        kind,
        http_status: Some(status),
        retry_after,
        code: code.map(str::to_owned),
    })
}

const MAX_DOCUMENT: usize = 256 * 1024;

pub(super) async fn document(mut response: Response, endpoint: Endpoint) -> Result<Value, Error> {
    let status = response.status();
    let delay = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| retry_after(h, SystemTime::now()));
    let http_error = |code: Option<&str>| response_error(status.as_u16(), delay, code, endpoint);
    if response
        .content_length()
        .is_some_and(|size| size > MAX_DOCUMENT as u64)
        || (!status.is_success()
            && response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(';').next())
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/html")))
    {
        return Err(http_error(None));
    }
    let mut bytes = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if bytes.len().saturating_add(chunk.len()) <= MAX_DOCUMENT => {
                bytes.extend_from_slice(&chunk)
            }
            Ok(None) => break,
            Err(_) if status.is_success() => {
                return Err(Error::Http(Failure {
                    kind: FailureKind::TemporarilyUnavailable,
                    http_status: Some(status.as_u16()),
                    retry_after: delay,
                    code: None,
                }));
            }
            _ => return Err(http_error(None)),
        }
    }
    let object = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(Value::is_object);
    if !status.is_success() {
        return Err(http_error(
            object.as_ref().and_then(|v| v["error"].as_str()),
        ));
    }
    object.ok_or_else(|| http_error(None))
}

/// Read a relying service's bounded JSON object. Only SIWK endpoints can
/// produce typed admission answers, even when a service sends the same code.
pub async fn service_document(response: Response) -> Result<Value, Error> {
    document(response, Endpoint::Service).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use FailureKind::*;
    use serde_json::json;
    use std::time::UNIX_EPOCH;

    async fn signup(response: Response) -> Result<Value, Error> {
        document(response, Endpoint::Signup).await
    }

    fn reply(status: u16, body: impl Into<Vec<u8>>) -> Response {
        http::Response::builder()
            .status(status)
            .header("retry-after", "17")
            .body(body.into())
            .unwrap()
            .into()
    }

    #[tokio::test]
    async fn p7_26_http_facts_survive_non_json_and_body_limits() {
        for status in [429, 500, 501, 502, 503, 504, 505, 599, 404, 200] {
            let kind = if matches!(status, 429 | 500..=599) {
                TemporarilyUnavailable
            } else {
                Misconfigured
            };
            for bytes in [
                b"<html>private detail</html>".to_vec(),
                vec![],
                vec![b'x'; MAX_DOCUMENT + 1],
            ] {
                let error = signup(reply(status, bytes)).await.unwrap_err();
                assert_eq!(
                    error.failure(),
                    Failure {
                        kind,
                        http_status: Some(status),
                        retry_after: Some(Duration::from_secs(17)),
                        code: None
                    }
                );
                assert!(!error.to_string().contains("private"));
            }
        }
        assert_eq!(signup(reply(200, b"{}".to_vec())).await.unwrap(), json!({}));
        assert_eq!(
            signup(reply(200, b"[]".to_vec()))
                .await
                .unwrap_err()
                .failure()
                .kind,
            Misconfigured
        );
    }

    #[tokio::test]
    async fn p7_26_only_matching_siwk_answers_are_admission_errors() {
        for (status, code, kind) in [
            (403, "signup_closed", RefusedForNow),
            (409, "operation_in_progress", RefusedForNow),
            (503, "upstream_unavailable", RefusedForNow),
            (400, "signup_closed", Misconfigured),
            (502, "signup_closed", TemporarilyUnavailable),
            (429, "rate_limited", TemporarilyUnavailable),
            (409, "account_id_reserved", Refused),
            (401, "signature_invalid", Refused),
            (403, "client_unknown", Misconfigured),
            (404, "unknown_endpoint", Misconfigured),
        ] {
            let body = json!({"error":code, "error_description":"private detail"}).to_string();
            let error = signup(reply(status, body.clone())).await.unwrap_err();
            assert_eq!(
                error.failure(),
                Failure {
                    kind,
                    http_status: Some(status),
                    retry_after: Some(Duration::from_secs(17)),
                    code: Some(code.into())
                }
            );
            assert!(!error.to_string().contains("private"));
            if code == "upstream_unavailable" {
                let error = document(reply(status, body.clone()), Endpoint::Provider)
                    .await
                    .unwrap_err();
                assert_eq!(error.failure().kind, TemporarilyUnavailable);
                assert_eq!(error.failure().code.as_deref(), Some(code));
            }
            assert_ne!(
                service_document(reply(status, body))
                    .await
                    .unwrap_err()
                    .failure()
                    .kind,
                RefusedForNow
            );
        }
        assert_eq!(
            signup(reply(403, br#"{"error":"invalid data"}"#.to_vec()))
                .await
                .unwrap_err()
                .failure()
                .code,
            None
        );
        assert_eq!(
            Error::Network.failure(),
            Failure::local(TemporarilyUnavailable)
        );
        for (error, kind) in [
            (SignerError::Unavailable, SignerUnavailable),
            (SignerError::Cancelled, SignerCancelled),
            (SignerError::Misconfigured, Misconfigured),
            (SignerError::Failed, SignerFailed),
        ] {
            assert_eq!(Error::from(error).failure(), Failure::local(kind));
        }
        assert_eq!(
            Error::from(rand::Error::new("entropy unavailable")).failure(),
            Failure::local(RandomUnavailable)
        );
        assert_eq!(Error::Database.failure(), Failure::local(LocalStorage));
        for error in [
            Error::InvalidConfiguration,
            Error::InvalidResponse,
            Error::BrowserRequired,
            Error::CallbackMismatch,
            Error::UntrustedDestination,
            Error::RedirectLimit,
        ] {
            assert_eq!(error.failure(), Failure::local(Misconfigured));
        }
    }
    #[test]
    fn p7_26_server_errors_follow_the_request_and_preserve_the_facts() {
        let delay = Some(Duration::from_secs(5));
        for endpoint in [Endpoint::Signup, Endpoint::Provider, Endpoint::Service] {
            for status in 500..600 {
                let failure =
                    response_error(status, delay, Some("server_error"), endpoint).failure();
                assert_eq!(failure.kind, Failure::oauth("server_error").kind);
                assert_eq!(
                    (
                        failure.http_status,
                        failure.retry_after,
                        failure.code.as_deref()
                    ),
                    (Some(status), delay, Some("server_error"))
                );
            }
            let expected = if endpoint == Endpoint::Signup {
                RefusedForNow
            } else {
                TemporarilyUnavailable
            };
            assert_eq!(
                response_error(503, delay, Some("upstream_unavailable"), endpoint)
                    .failure()
                    .kind,
                expected
            );
        }
    }

    #[test]
    fn b2_02_parses_http_retry_after() {
        assert_eq!(retry_after("12", UNIX_EPOCH), Some(Duration::from_secs(12)));
        assert_eq!(
            retry_after("Thu, 01 Jan 1970 00:00:03 GMT", UNIX_EPOCH),
            Some(Duration::from_secs(3))
        );
        assert_eq!(
            retry_after(
                "Thu, 01 Jan 1970 00:00:00 GMT",
                UNIX_EPOCH + Duration::from_secs(1)
            ),
            Some(Duration::ZERO)
        );
        assert_eq!(retry_after("-1", UNIX_EPOCH), None);
    }
}
