//! P1 local service peer. Run the integration contract before exposing readiness.
use axum::{Router, routing::get};
use did_login::{config::Config, integration::DeviceId};
use test_integration::Service;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    Config::from_settings(
        std::env::var("DID_LOGIN_ISSUER").ok().as_deref(),
        std::env::var("DID_LOGIN_SIGNUP_MODES").ok().as_deref(),
        std::env::var("DID_LOGIN_DEVELOPMENT").as_deref() == Ok("true"),
    )?;
    let service = Service::default();
    integration_conformance::check(&service, "readiness", &DeviceId("test".into())).await?;
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    axum::serve(
        listener,
        Router::new()
            .route("/health", get(|| async { "ready" }))
            .with_state::<()>(std::sync::Arc::new(service)),
    )
    .await?;
    Ok(())
}
