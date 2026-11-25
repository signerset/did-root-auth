use super::*;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{
    fs::OpenOptions,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

/// Caller chooses a protected directory shared only by its cooperating processes.
pub struct SessionStore {
    path: PathBuf,
}
#[derive(Clone)]
pub struct StoredSession {
    pub session: IntegrationSession,
    pub generation: i64,
    pub expires_at: i64,
}

struct Scope<'a> {
    provider: &'a str,
    account: &'a str,
    did: &'a str,
}
enum Decision {
    Use(StoredSession),
    Wait,
    Renew(String, i64),
}
impl SessionStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        let path = path.as_ref().to_owned();
        // SQLite may return BUSY immediately when two new connections both switch
        // to WAL. Serialize the one-time initialization across native processes.
        let mut lock_name = path.as_os_str().to_owned();
        lock_name.push(".init-lock");
        let init = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(lock_name)
            .map_err(|_| Error::Database)?;
        init.lock().map_err(|_| Error::Database)?;
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| Error::Database)?;
        let store = Self { path };
        store.connect()?.execute_batch(
            "PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS did_login_sessions(
        provider TEXT NOT NULL,account TEXT NOT NULL,did TEXT NOT NULL,
        payload BLOB,generation INTEGER NOT NULL DEFAULT 0,expires_at INTEGER NOT NULL DEFAULT 0,
        owner TEXT,lease_until INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(provider,account,did));",
        )?;
        Ok(store)
    }
    fn connect(&self) -> Result<Connection, Error> {
        let db = Connection::open(&self.path)?;
        db.busy_timeout(Duration::from_secs(5))?;
        Ok(db)
    }
    /// Store an initial signup or enrollment result once. Never replace a newer renewal.
    pub fn seed(&self, device: &DeviceClient, session: &IntegrationSession) -> Result<(), Error> {
        let expires = time()? + i64::from(session.expires_in);
        let data = serde_json::to_vec(session).map_err(|_| Error::Database)?;
        self.connect()?.execute("INSERT INTO did_login_sessions(provider,account,did,payload,expires_at,generation) VALUES (?1,?2,?3,?4,?5,1) ON CONFLICT DO NOTHING",params![device.base.as_str(),session.account_id,device.did,data,expires])?;
        Ok(())
    }
    fn decide(
        &self,
        scope: &Scope<'_>,
        rejected: Option<i64>,
        ahead: u32,
        now: i64,
    ) -> Result<Decision, Error> {
        let mut db = self.connect()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let keys = params![scope.provider, scope.account, scope.did];
        tx.execute("INSERT INTO did_login_sessions(provider,account,did) VALUES(?1,?2,?3) ON CONFLICT DO NOTHING",keys)?;
        let (data,generation,exp,busy):(Option<Vec<u8>>,i64,i64,i64)=tx.query_row("SELECT payload,generation,expires_at,lease_until FROM did_login_sessions WHERE provider=?1 AND account=?2 AND did=?3",keys,|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
        // Persist a service rejection for all participants, including after a crashed renewal.
        if rejected == Some(generation) && data.is_some() {
            tx.execute("UPDATE did_login_sessions SET expires_at=0 WHERE provider=?1 AND account=?2 AND did=?3",keys)?;
        } else if let Some(data) = data {
            let session: IntegrationSession =
                serde_json::from_slice(&data).map_err(|_| Error::Database)?;
            let margin = i64::from(ahead.min(session.expires_in / 2));
            if exp > now + margin {
                tx.commit()?;
                return Ok(Decision::Use(StoredSession {
                    session,
                    generation,
                    expires_at: exp,
                }));
            }
        }
        if busy > now {
            tx.commit()?;
            return Ok(Decision::Wait);
        }
        let owner = random()?;
        // A request is bounded by the transport timeout and the SIWK signature window.
        // The longer lease permits a slow platform signature and is recoverable after a crash.
        tx.execute("UPDATE did_login_sessions SET owner=?4,lease_until=?5 WHERE provider=?1 AND account=?2 AND did=?3",params![scope.provider,scope.account,scope.did,&owner,now+90])?;
        tx.commit()?;
        Ok(Decision::Renew(owner, generation))
    }
    fn save(
        &self,
        scope: &Scope<'_>,
        owner: &str,
        previous: i64,
        value: &IntegrationSession,
        started: i64,
    ) -> Result<Option<StoredSession>, Error> {
        let exp = started + i64::from(value.expires_in);
        let bytes = serde_json::to_vec(value).map_err(|_| Error::Database)?;
        let written=self.connect()?.execute("UPDATE did_login_sessions SET payload=?4,expires_at=?5,generation=generation+1,owner=NULL,lease_until=0 WHERE provider=?1 AND account=?2 AND did=?3 AND owner=?6 AND generation=?7",params![scope.provider,scope.account,scope.did,bytes,exp,owner,previous])?;
        Ok((written == 1).then(|| StoredSession {
            session: value.clone(),
            generation: previous + 1,
            expires_at: exp,
        }))
    }
    /// Supply the generation that the service rejected. An already newer session wins.
    pub async fn current(
        &self,
        device: &DeviceClient,
        account: &str,
        rejected: Option<i64>,
        renew_before: u32,
    ) -> Result<StoredSession, Error> {
        let scope = Scope {
            provider: device.base.as_str(),
            account,
            did: device.did(),
        };
        loop {
            let started = time()?;
            match self.decide(&scope, rejected, renew_before, started)? {
                Decision::Use(session) => return Ok(session),
                Decision::Wait => tokio::time::sleep(Duration::from_millis(100)).await,
                Decision::Renew(owner, generation) => match device.login(account).await {
                    Ok(session) => {
                        if let Some(stored) =
                            self.save(&scope, &owner, generation, &session, started)?
                        {
                            return Ok(stored);
                        }
                    }
                    Err(e) => {
                        self.connect()?.execute("UPDATE did_login_sessions SET owner=NULL,lease_until=0 WHERE provider=?1 AND account=?2 AND did=?3 AND owner=?4",params![scope.provider,scope.account,scope.did,&owner])?;
                        return Err(e);
                    }
                },
            }
        }
    }
    pub fn read(
        &self,
        device: &DeviceClient,
        account: &str,
    ) -> Result<Option<StoredSession>, Error> {
        let row=self.connect()?.query_row("SELECT payload,generation,expires_at FROM did_login_sessions WHERE provider=?1 AND account=?2 AND did=?3 AND payload IS NOT NULL",params![device.base.as_str(),account,device.did()],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get(1)?,r.get(2)?))).optional()?;
        row.map(|(data, generation, expires_at)| {
            Ok(StoredSession {
                session: serde_json::from_slice(&data).map_err(|_| Error::Database)?,
                generation,
                expires_at,
            })
        })
        .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn late_owner_cannot_replace_recovered_generation() {
        let path = std::env::temp_dir().join(random().unwrap() + ".sqlite");
        let one = SessionStore::open(&path).unwrap();
        let two = SessionStore::open(&path).unwrap();
        let scope = Scope {
            provider: "https://example.test",
            account: "original",
            did: "device",
        };
        let Decision::Renew(old, first) = one.decide(&scope, None, 0, 100).unwrap() else {
            panic!("expected first lease")
        };
        assert!(matches!(
            two.decide(&scope, None, 0, 120).unwrap(),
            Decision::Wait
        ));
        let Decision::Renew(new, second) = two.decide(&scope, None, 0, 191).unwrap() else {
            panic!("expected new lease")
        };
        let session = IntegrationSession {
            account_id: "original".into(),
            user_id: "service".into(),
            device_id: "device".into(),
            access_token: "new".into(),
            expires_in: 300,
        };
        assert!(
            two.save(&scope, &new, second, &session, 191)
                .unwrap()
                .is_some()
        );
        let mut stale = session.clone();
        stale.access_token = "stale".into();
        assert!(
            one.save(&scope, &old, first, &stale, 100)
                .unwrap()
                .is_none()
        );
        let Decision::Use(stored) = one.decide(&scope, None, 0, 200).unwrap() else {
            panic!("expected stored result")
        };
        assert_eq!(stored.session.access_token, "new");
        drop(one);
        drop(two);
        std::fs::remove_file(&path).unwrap();
        let mut lock = path.into_os_string();
        lock.push(".init-lock");
        std::fs::remove_file(lock).unwrap();
    }
}
