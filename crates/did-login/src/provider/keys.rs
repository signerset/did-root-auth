//! Private provider material lives only in the provider's persistent filesystem.
use super::*;
use crate::storage::random_code;
use jsonwebtoken::{EncodingKey, Header, jwk::Jwk};
use p256::pkcs8::{EncodePrivateKey, LineEnding};
use rand::{RngCore, rngs::OsRng};
use std::{
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
};
use tokio_postgres::Transaction;

pub(super) struct PrivateKeys {
    directory: PathBuf,
    pub(super) subject: [u8; 32],
}
fn failed() -> Problem {
    Problem::new(503, "upstream_unavailable")
}

impl PrivateKeys {
    pub(super) async fn open(database: &Database) -> Result<Self, &'static str> {
        let directory = PathBuf::from(
            env::var_os("DID_LOGIN_PRIVATE_DIR").unwrap_or_else(|| "/var/lib/did-login".into()),
        );
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)
            .map_err(|_| "cannot open provider private directory")?;
        let mut client = database
            .connect()
            .await
            .map_err(|_| "cannot check provider private store")?;
        let tx = client
            .transaction()
            .await
            .map_err(|_| "cannot check provider private store")?;
        tx.batch_execute("SELECT pg_advisory_xact_lock(814575021211022251)")
            .await
            .map_err(|_| "cannot lock provider private store")?;
        let exists = tx
            .query_opt(
                "SELECT 1 FROM signup_policy WHERE name='subject_store_initialized'",
                &[],
            )
            .await
            .map_err(|_| "cannot check subject store")?
            .is_some();
        let path = directory.join("subject.secret");
        if !exists && !path.exists() {
            let mut bytes = [0; 32];
            OsRng
                .try_fill_bytes(&mut bytes)
                .map_err(|_| "cannot generate subject secret")?;
            Self::save(&directory, "subject.secret", &bytes)
                .map_err(|_| "cannot create subject secret")?;
        }
        let subject = fs::read(path)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or("missing or invalid subject secret")?;
        tx.execute("INSERT INTO signup_policy VALUES ('subject_store_initialized','true') ON CONFLICT DO NOTHING",&[]).await.map_err(|_|"cannot record subject store")?;
        tx.commit()
            .await
            .map_err(|_| "cannot initialize subject store")?;
        Ok(Self { directory, subject })
    }
    fn save(directory: &std::path::Path, name: &str, data: &[u8]) -> Result<(), Problem> {
        let temporary = directory.join(random_code()?);
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|_| failed())?;
        let write = (|| {
            file.write_all(data)?;
            file.sync_all()?;
            fs::hard_link(&temporary, directory.join(name))?;
            fs::File::open(directory)?.sync_all()
        })();
        let _ = fs::remove_file(temporary);
        write.map_err(|_| failed())
    }
    fn read(&self, kid: &str, alg: Algorithm) -> Result<EncodingKey, Problem> {
        if !kid
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            || kid.is_empty()
        {
            return Err(failed());
        }
        let pem = fs::read(self.directory.join(kid)).map_err(|_| failed())?;
        match alg {
            Algorithm::RS256 => EncodingKey::from_rsa_pem(&pem),
            Algorithm::ES256 => EncodingKey::from_ec_pem(&pem),
            _ => return Err(failed()),
        }
        .map_err(|_| failed())
    }
    pub(super) async fn publish(&self, db: &Database, algorithm: &str) -> Result<Value, Problem> {
        let alg = algorithm_of(algorithm)?;
        let pem = tokio::task::spawn_blocking(move || match alg {
            Algorithm::RS256 => rsa::RsaPrivateKey::new(&mut OsRng, 2048)
                .map_err(|_| failed())?
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|_| failed()),
            Algorithm::ES256 => p256::SecretKey::random(&mut OsRng)
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|_| failed()),
            _ => Err(failed()),
        })
        .await
        .map_err(|_| failed())??;
        let kid = random_code()?;
        Self::save(&self.directory, &kid, pem.as_bytes())?;
        let key = self.read(&kid, alg)?;
        let mut jwk =
            serde_json::to_value(Jwk::from_encoding_key(&key, alg).map_err(|_| failed())?)
                .map_err(|_| failed())?;
        jwk["kid"] = json!(kid);
        jwk["use"] = json!("sig");
        jwk["alg"] = json!(algorithm);
        db.connect()
            .await?
            .execute(
                "INSERT INTO oidc_keys(kid,algorithm,jwk,state) VALUES ($1,$2,$3,'published')",
                &[&kid, &algorithm, &jwk],
            )
            .await
            .map_err(Error::from)?;
        Ok(json!({"kid":kid}))
    }
    pub(super) async fn sign(
        &self,
        tx: &Transaction<'_>,
        alg: &str,
        typ: &str,
        claims: &Value,
    ) -> Result<String, Problem> {
        let expiry = claims["exp"].as_i64().ok_or_else(failed)?;
        let row=tx.query_opt("UPDATE oidc_keys SET last_exp=GREATEST(last_exp,$2) WHERE algorithm=$1 AND state='active' RETURNING kid",&[&alg,&expiry]).await.map_err(Error::from)?.ok_or_else(failed)?;
        let kid: String = row.get(0);
        let algorithm = algorithm_of(alg)?;
        let mut header = Header::new(algorithm);
        header.kid = Some(kid.clone());
        header.typ = Some(typ.to_owned());
        jsonwebtoken::encode(&header, claims, &self.read(&kid, algorithm)?).map_err(|_| failed())
    }
}
pub(super) fn algorithm_of(name: &str) -> Result<Algorithm, Problem> {
    match name {
        "RS256" => Ok(Algorithm::RS256),
        "ES256" => Ok(Algorithm::ES256),
        _ => Err(Problem::invalid()),
    }
}
pub(super) async fn key_state(db: &Database, kid: &str, activate: bool) -> Result<Value, Problem> {
    let mut client = db.connect().await?;
    let tx = client.transaction().await.map_err(Error::from)?;
    tx.batch_execute("SELECT pg_advisory_xact_lock(814575021211022252)")
        .await
        .map_err(Error::from)?;
    let row = tx
        .query_opt(
            "SELECT algorithm,state FROM oidc_keys WHERE kid=$1 FOR UPDATE",
            &[&kid],
        )
        .await
        .map_err(Error::from)?
        .ok_or_else(Problem::invalid)?;
    let state: &str = row.get(1);
    let alg: &str = row.get(0);
    if activate {
        if state != "published" {
            return Err(Problem::invalid());
        }
        tx.execute(
            "UPDATE oidc_keys SET state='retired' WHERE algorithm=$1 AND state='active'",
            &[&alg],
        )
        .await
        .map_err(Error::from)?;
    }
    let next = if activate { "active" } else { "retired" };
    tx.execute("UPDATE oidc_keys SET state=$2 WHERE kid=$1", &[&kid, &next])
        .await
        .map_err(Error::from)?;
    tx.commit().await.map_err(Error::from)?;
    Ok(json!({}))
}
pub(super) async fn jwks(State(p): State<Arc<Provider>>) -> Result<Json<Value>, Problem> {
    let rows = p
        .database
        .connect()
        .await?
        .query(
            "SELECT jwk FROM oidc_keys WHERE state<>'retired' OR last_exp>$1 ORDER BY kid",
            &[&now()],
        )
        .await
        .map_err(Error::from)?;
    Ok(Json(
        json!({"keys":rows.iter().map(|r|r.get::<_,Value>(0)).collect::<Vec<_>>()}),
    ))
}
