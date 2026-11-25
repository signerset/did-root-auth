#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    did_login::provider::serve(None).await
}
