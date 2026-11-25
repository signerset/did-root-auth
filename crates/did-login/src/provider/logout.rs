use super::*;
use crate::storage::random_code;

pub(super) fn http_client() -> Result<reqwest::Client, &'static str> {
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5));
    if let Some(path) = env::var_os("DID_LOGIN_LOGOUT_CA_FILE") {
        let pem = fs::read(path).map_err(|_| "cannot read logout CA")?;
        builder = builder.tls_certs_merge([
            reqwest::Certificate::from_pem(&pem).map_err(|_| "invalid logout CA")?
        ]);
    }
    builder
        .build()
        .map_err(|_| "cannot configure logout transport")
}
impl Provider {
    pub(super) async fn deliver_logout(&self) -> Result<bool, Problem> {
        let mut connection = self.database.connect().await?;
        let tx = connection.transaction().await.map_err(Error::from)?;
        let time = now();
        tx.execute(
            "DELETE FROM oidc_logout WHERE created_at<=$1",
            &[&(time - self.logout_deadline)],
        )
        .await
        .map_err(Error::from)?;
        let row=tx.query_opt("SELECT q.id::text,q.subject,q.sid,c.client_id,c.registration->>'backchannel_logout_uri',c.registration->>'algorithm', (c.registration->>'token_lifetime')::bigint FROM oidc_logout q JOIN oidc_clients c ON q.client_instance=c.instance WHERE q.next_attempt<=$1 ORDER BY q.next_attempt,q.created_at,q.id LIMIT 1 FOR UPDATE OF q SKIP LOCKED",&[&time]).await.map_err(Error::from)?;
        let Some(row) = row else {
            tx.commit().await.map_err(Error::from)?;
            return Ok(false);
        };
        let id: &str = row.get(0);
        let Some(uri) = row.get::<_, Option<&str>>(4) else {
            tx.execute("DELETE FROM oidc_logout WHERE id=$1::text::uuid", &[&id])
                .await
                .map_err(Error::from)?;
            tx.commit().await.map_err(Error::from)?;
            return Ok(true);
        };
        // Claim this delivery before contacting the RP. A crash leaves it eligible for retry.
        tx.execute(
            "UPDATE oidc_logout SET next_attempt=$2 WHERE id=$1::text::uuid",
            &[&id, &(time + self.logout_retry)],
        )
        .await
        .map_err(Error::from)?;
        let mut claims = json!({"iss":self.issuer(),"aud":row.get::<_,&str>(3),"iat":time,"exp":time+row.get::<_,i64>(6),"jti":random_code()?,"events":{"http://schemas.openid.net/event/backchannel-logout":{}}});
        if let Some(sid) = row.get::<_, Option<&str>>(2) {
            claims["sid"] = json!(sid);
        } else {
            claims["sub"] = json!(row.get::<_, &str>(1));
        }
        let token = self
            .keys
            .sign(&tx, row.get(5), "logout+jwt", &claims)
            .await?;
        tx.commit().await.map_err(Error::from)?;
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("logout_token", &token)
            .finish();
        let result = self
            .logout_http
            .post(uri)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await;
        if result.is_ok_and(|r| matches!(r.status().as_u16(), 200 | 204)) {
            connection
                .execute("DELETE FROM oidc_logout WHERE id=$1::text::uuid", &[&id])
                .await
                .map_err(Error::from)?;
        }
        Ok(true)
    }
    pub(super) async fn purge_oauth(&self) -> Result<(), Error> {
        let client = self.database.connect().await?;
        let time = now();
        for table in ["oidc_userinfo", "oidc_assertions"] {
            client
                .execute(
                    &format!("DELETE FROM {table} WHERE expires_at<=$1"),
                    &[&time],
                )
                .await?;
        }
        client
            .execute(
                "DELETE FROM oidc_requests WHERE COALESCE(code_exp,expires_at)<=$1",
                &[&time],
            )
            .await?;
        Ok(())
    }
}
pub(super) fn start(provider: Arc<Provider>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            for _ in 0..32 {
                match provider.deliver_logout().await {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(_) => {
                        eprintln!("logout delivery will retry");
                        break;
                    }
                }
            }
        }
    });
}
