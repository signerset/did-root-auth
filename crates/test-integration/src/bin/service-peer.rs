#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let verifier = std::fs::read_to_string(std::env::var("TEST_CREDENTIAL_HASH_FILE")?)?;
    axum::serve(
        tokio::net::TcpListener::bind("0.0.0.0:8080").await?,
        test_integration::remote::peer(verifier.trim().into()),
    )
    .await?;
    Ok(())
}
