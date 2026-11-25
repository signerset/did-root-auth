use std::{env, fs, sync::Arc};
use test_integration::remote::Remote;
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let token = fs::read_to_string(env::var("TEST_INTEGRATION_CREDENTIAL_FILE")?)?;
    let service = Remote::new(env::var("TEST_INTEGRATION_RPC")?, token.trim().into())?;
    if env::args().nth(1).as_deref() == Some("--reconcile-fixture") {
        let provider =
            did_login::provider::Provider::from_environment(Some(Arc::new(service))).await?;
        provider
            .reconcile_once(0, 86400)
            .await
            .map_err(|_| "fixture reconciliation failed")?;
        return Ok(());
    }
    did_login::provider::serve(Some(Arc::new(service))).await
}
