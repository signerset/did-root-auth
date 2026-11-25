use super::*;
use crate::oidc::code_verifier_digest;
use serde::Serialize;
use std::collections::HashSet;
use tokio_postgres::Transaction;

fn pairwise() -> String {
    "pairwise".into()
}
fn rs256() -> String {
    "RS256".into()
}
fn lifetime() -> i64 {
    300
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registration {
    pub(super) client_id: String,
    #[serde(default)]
    pub(super) direct: bool,
    #[serde(default)]
    pub(super) authorization_code: bool,
    #[serde(default)]
    pub(super) redirect_uris: Vec<String>,
    #[serde(default = "pairwise")]
    pub(super) subject_type: String,
    #[serde(default = "rs256")]
    pub(super) algorithm: String,
    #[serde(default = "lifetime")]
    pub(super) token_lifetime: i64,
    pub(super) backchannel_logout_uri: Option<String>,
    pub(super) token_endpoint_auth_method: Option<String>,
    pub(super) jwks: Option<jsonwebtoken::jwk::JwkSet>,
}
fn https_endpoint(raw: &str) -> Result<Url, Problem> {
    let u = Url::parse(raw).map_err(|_| Problem::invalid())?;
    if u.scheme() != "https"
        || u.host().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
    {
        return Err(Problem::invalid());
    }
    Ok(u)
}
impl Registration {
    fn validate(&self, require_logout: bool) -> Result<String, Problem> {
        if self.client_id.is_empty()
            || self.client_id.len() > 255
            || !(self.direct || self.authorization_code)
            || !(1..=900).contains(&self.token_lifetime)
        {
            return Err(Problem::invalid());
        }
        keys::algorithm_of(&self.algorithm)?;
        if let Some(uri) = &self.backchannel_logout_uri {
            https_endpoint(uri)?;
        } else if require_logout {
            return Err(Problem::invalid());
        }
        let mut hosts = HashSet::new();
        for raw in &self.redirect_uris {
            hosts.insert(
                https_endpoint(raw)?
                    .host_str()
                    .ok_or_else(Problem::invalid)?
                    .to_owned(),
            );
        }
        if self.authorization_code {
            if self.redirect_uris.is_empty() {
                return Err(Problem::invalid());
            }
            match self.token_endpoint_auth_method.as_deref() {
                Some("client_secret_basic") if self.jwks.is_none() => {}
                Some("private_key_jwt")
                    if self.jwks.as_ref().is_some_and(|j| {
                        !j.keys.is_empty()
                            && j.keys.iter().all(|k| {
                                matches!(
                                    k.algorithm,
                                    jsonwebtoken::jwk::AlgorithmParameters::RSA(_)
                                        | jsonwebtoken::jwk::AlgorithmParameters::EllipticCurve(_)
                                )
                            })
                    }) => {}
                _ => return Err(Problem::invalid()),
            }
        } else if !self.redirect_uris.is_empty()
            || self.jwks.is_some()
            || self.token_endpoint_auth_method.is_some()
        {
            return Err(Problem::invalid());
        }
        match self.subject_type.as_str() {
            "public" => Ok(String::new()),
            "pairwise" if !self.authorization_code => Ok(self.client_id.clone()),
            "pairwise" if hosts.len() == 1 => Ok(hosts.into_iter().next().expect("one sector")),
            _ => Err(Problem::invalid()),
        }
    }
}
impl Provider {
    pub(super) async fn save_client(
        &self,
        reg: Registration,
        secret: Option<String>,
        update: bool,
    ) -> Result<Value, Problem> {
        let sector = reg.validate(self.require_logout)?;
        let mut client = self.database.connect().await?;
        let tx = client.transaction().await.map_err(Error::from)?;
        let current=tx.query_opt("SELECT registration->>'subject_type',sector,secret_hash FROM oidc_clients WHERE client_id=$1 FOR UPDATE",&[&reg.client_id]).await.map_err(Error::from)?;
        if current.is_some() != update {
            return Err(Problem::new(409, "registration_conflict"));
        }
        if current.as_ref().is_some_and(|row| {
            row.get::<_, &str>(0) != reg.subject_type || row.get::<_, &str>(1) != sector
        }) {
            return Err(Problem::new(409, "registration_conflict"));
        }
        let hash = match (reg.token_endpoint_auth_method.as_deref(), secret) {
            (Some("client_secret_basic"), Some(value)) if value.len() >= 32 => {
                Some(code_verifier_digest(&value))
            }
            (Some("client_secret_basic"), None) => Some(
                current
                    .as_ref()
                    .and_then(|r| r.get::<_, Option<String>>(2))
                    .ok_or_else(Problem::invalid)?,
            ),
            (_, None) => None,
            _ => return Err(Problem::invalid()),
        };
        let data = serde_json::to_value(&reg).map_err(|_| Problem::invalid())?;
        if update {
            tx.execute(
                "UPDATE oidc_clients SET registration=$2,secret_hash=$3 WHERE client_id=$1",
                &[&reg.client_id, &data, &hash],
            )
            .await
            .map_err(Error::from)?;
            tx.execute("DELETE FROM oidc_requests WHERE client_instance=(SELECT instance FROM oidc_clients WHERE client_id=$1)",&[&reg.client_id]).await.map_err(Error::from)?;
        } else {
            let count=tx.execute("INSERT INTO oidc_clients(client_id,registration,sector,secret_hash) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING",&[&reg.client_id,&data,&sector,&hash]).await.map_err(Error::from)?;
            if count != 1 {
                return Err(Problem::new(409, "registration_conflict"));
            }
        }
        tx.commit().await.map_err(Error::from)?;
        Ok(json!({}))
    }
}
pub(super) struct Service {
    pub(super) reg: Registration,
    pub(super) instance: String,
    pub(super) sector: String,
    pub(super) secret_hash: Option<String>,
}
pub(super) async fn registered(tx: &Transaction<'_>, id: &str) -> Result<Service, Problem> {
    let row=tx.query_opt("SELECT registration,instance::text,sector,secret_hash FROM oidc_clients WHERE client_id=$1 FOR SHARE",&[&id]).await.map_err(Error::from)?.ok_or(Problem::new(403,"client_unknown"))?;
    Ok(Service {
        reg: serde_json::from_value(row.get(0)).map_err(|_| Error::Database)?,
        instance: row.get(1),
        sector: row.get(2),
        secret_hash: row.get(3),
    })
}
