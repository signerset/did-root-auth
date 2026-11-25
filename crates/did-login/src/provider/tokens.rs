use super::*;
use crate::{
    oidc::derive_subject,
    storage::{account_state, random_code},
};
use clients::Service;
use tokio_postgres::Transaction;

pub(super) struct Identity {
    pub(super) enrollment: String,
    pub(super) username: Option<String>,
}
pub(super) async fn eligible(
    tx: &Transaction<'_>,
    account: &str,
    did: &str,
) -> Result<Identity, Problem> {
    let row=tx.query_opt("SELECT a.state,e.enrollment_id::text,a.username FROM accounts a JOIN enrollments e USING(account_id) WHERE a.account_id=$1 AND e.did=$2 AND e.state='active' FOR SHARE OF a,e",&[&account,&did]).await.map_err(Error::from)?.ok_or(Error::KeyNotEnrolled)?;
    account_state(row.get(0))?;
    Ok(Identity {
        enrollment: row.get(1),
        username: row.get(2),
    })
}
pub(super) struct Grant<'a> {
    pub(super) account: &'a str,
    pub(super) identity: &'a Identity,
    pub(super) auth_time: i64,
    pub(super) nonce: Option<&'a str>,
    pub(super) profile: bool,
}
impl Provider {
    pub(super) async fn claims(
        &self,
        tx: &Transaction<'_>,
        client: &Service,
        grant: Grant<'_>,
    ) -> Result<Value, Problem> {
        let reg = &client.reg;
        let sector = (reg.subject_type == "pairwise").then_some(client.sector.as_str());
        let args: [&(dyn tokio_postgres::types::ToSql + Sync); 3] =
            [&grant.account, &reg.subject_type, &client.sector];
        let sub:String=if let Some(row)=tx.query_opt("SELECT subject FROM oidc_subjects WHERE account_id=$1 AND namespace=$2 AND sector=$3",&args).await.map_err(Error::from)?{row.get(0)}else{
            let derived=derive_subject(&self.keys.subject,grant.account,sector);
            let result=tx.query_one("INSERT INTO oidc_subjects(account_id,namespace,sector,subject) VALUES($1,$2,$3,$4) ON CONFLICT(account_id,namespace,sector) DO UPDATE SET subject=oidc_subjects.subject RETURNING subject",&[&grant.account,&reg.subject_type,&client.sector,&derived]).await;
            match result{
                Ok(row)=>row.get(0),
                Err(e) if e.code()==Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION)=>{eprintln!("OIDC subject derivation collision; issuance refused");return Err(Error::Conflict.into());}
                Err(e)=>return Err(Error::from(e).into())
            }
        };
        let sid:String=tx.query_one("INSERT INTO enrollment_sessions(client_id,enrollment_id) VALUES ($1,$2::text::uuid) ON CONFLICT(client_id,enrollment_id) DO UPDATE SET client_id=EXCLUDED.client_id RETURNING sid::text",&[&reg.client_id,&grant.identity.enrollment]).await.map_err(Error::from)?.get(0);
        tx.execute("INSERT INTO oidc_signins(client_instance,enrollment_id,subject,sid) VALUES ($1::text::uuid,$2::text::uuid,$3,$4) ON CONFLICT DO NOTHING",&[&client.instance,&grant.identity.enrollment,&sub,&sid]).await.map_err(Error::from)?;
        let iat = now();
        let mut claims = json!({"iss":self.issuer(),"sub":sub,"aud":reg.client_id,"iat":iat,"exp":iat+reg.token_lifetime,"jti":random_code()?,"auth_time":grant.auth_time,"amr":["pop"],"sid":sid});
        if let Some(value) = grant.nonce {
            claims["nonce"] = json!(value);
        }
        if grant.profile
            && let Some(name) = &grant.identity.username
        {
            claims["preferred_username"] = json!(name);
        }
        Ok(claims)
    }
    pub(super) async fn direct(
        &self,
        account: &str,
        signed: &did_sig::Verified,
        nonce: &Nonce<'_>,
    ) -> Result<Value, Problem> {
        let client_id = optional_string(&signed.body, "client_id")?.ok_or_else(Problem::invalid)?;
        let mut guard = self.database.login_guard(&signed.canonical_did).await?;
        let tx = guard.client.transaction().await.map_err(Error::from)?;
        let identity = eligible(&tx, account, &signed.canonical_did).await?;
        let service = clients::registered(&tx, client_id).await?;
        if !service.reg.direct {
            return Err(Problem::new(403, "client_unknown"));
        }
        nonce.claim(&tx, &signed.canonical_did).await?;
        let claims = self
            .claims(
                &tx,
                &service,
                Grant {
                    account,
                    identity: &identity,
                    auth_time: signed.created,
                    nonce: None,
                    profile: false,
                },
            )
            .await?;
        let token = self
            .keys
            .sign(&tx, &service.reg.algorithm, "JWT", &claims)
            .await?;
        tx.commit().await.map_err(Error::from)?;
        Ok(
            json!({"access_token":token,"issued_token_type":"urn:ietf:params:oauth:token-type:id_token","token_type":"N_A","expires_in":service.reg.token_lifetime}),
        )
    }
}
