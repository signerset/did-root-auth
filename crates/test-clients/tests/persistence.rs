use did_login::{
    integration::{AccountState, DeviceId, Integration, ServiceUser, SessionId},
    storage::{Admission, Database, Error, Nonce, operations::Backend},
};
use integration_conformance::Observe;
use std::{env, time::Duration};
use test_integration::Service;

fn fixtures() -> (Database, Vec<[String; 2]>) {
    let mut pg = tokio_postgres::Config::new();
    pg.host("127.0.0.1")
        .port(env::var("SIWK_TEST_DB_PORT").unwrap().parse().unwrap())
        .user("postgres")
        .dbname("postgres")
        .password(env::var("SIWK_TEST_DB_PASSWORD").unwrap());
    (
        Database::new(pg),
        serde_json::from_str(&env::var("SIWK_TEST_KEYS").unwrap()).unwrap(),
    )
}
fn nonce(value: &str) -> Nonce<'_> {
    Nonce {
        value,
        retain_through: 200,
    }
}
async fn count(db: &Database, query: &str) -> i64 {
    db.connect()
        .await
        .unwrap()
        .query_one(query, &[])
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
#[ignore = "requires the disposable PostgreSQL fixture"]
async fn evaluation_completion_contention() {
    let (db, keys) = fixtures();
    let did = &keys[0][0];
    let holder = db.lock(did).await.unwrap();
    let ticket = holder.begin_evaluation().await.unwrap();
    let release = async {
        tokio::time::timeout(Duration::from_secs(3), async {
            while count(
                &db,
                "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted",
            )
            .await
                == 0
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        drop(holder);
    };
    let (result, ()) = tokio::join!(db.complete_evaluation(did, &ticket), release);
    let guard = result.unwrap();
    assert!(matches!(db.lock(did).await, Err(Error::InProgress)));
    let next = guard.begin_evaluation().await.unwrap();
    // A holder outlasting the five-second DB lock timeout must not strand the ticket.
    assert!(matches!(
        db.complete_evaluation(did, &next).await,
        Err(Error::InProgress)
    ));
    let replacement = guard.begin_evaluation().await.unwrap();
    drop(guard);
    assert!(matches!(
        db.complete_evaluation(did, &next).await,
        Err(Error::UpstreamUnavailable)
    ));
    db.complete_evaluation(did, &replacement).await.unwrap();
}

async fn race_nonce(db: &Database, did: &str) {
    async fn insert(db: &Database, did: &str) -> Result<(), Error> {
        let mut client = db.connect().await?;
        let tx = client.transaction().await?;
        nonce("concurrent").claim(&tx, did).await?;
        tx.commit().await?;
        Ok(())
    }
    let (one, two) = tokio::join!(insert(db, did), insert(db, did));
    assert!(matches!(
        (one, two),
        (Ok(()), Err(Error::Replay)) | (Err(Error::Replay), Ok(()))
    ));
    assert_eq!(db.prune_nonces(200).await.unwrap(), 0);
    assert_eq!(insert(db, did).await, Err(Error::Replay));
    assert_eq!(db.prune_nonces(201).await.unwrap(), 1);
}
async fn races(db: &Database, keys: &[[String; 2]]) {
    async fn reserve(
        db: &Database,
        key: &str,
        name: &str,
        iss: &str,
        jti: &str,
        limit: i64,
    ) -> Result<(), Error> {
        let mut guard = db.lock(key).await?;
        let token = Admission::Issuer {
            issuer: iss,
            jti,
            reference: Some("fixture-ref"),
            limit,
        };
        guard
            .signup(Some(name), Some(&token), true, &nonce("race"), 100)
            .await?;
        Ok(())
    }
    let (a, b) = tokio::join!(
        reserve(db, &keys[4][0], "same-name", "test-A", "1", 100),
        reserve(db, &keys[5][0], "same-name", "test-A", "2", 100)
    );
    assert!(matches!(
        (a, b),
        (Ok(()), Err(Error::UsernameTaken)) | (Err(Error::UsernameTaken), Ok(()))
    ));
    let (a, b) = tokio::join!(
        reserve(db, &keys[6][0], "other-a", "one-slot", "a", 1),
        reserve(db, &keys[7][0], "other-b", "one-slot", "b", 1)
    );
    assert!(matches!(
        (a, b),
        (Ok(()), Err(Error::LimitReached)) | (Err(Error::LimitReached), Ok(()))
    ));
    let (a, b) = tokio::join!(
        reserve(db, &keys[8][0], "jti-a", "same-jti", "shared", 100),
        reserve(db, &keys[9][0], "jti-b", "same-jti", "shared", 100)
    );
    assert!(matches!(
        (a, b),
        (Ok(()), Err(Error::AdmissionInvalid)) | (Err(Error::AdmissionInvalid), Ok(()))
    ));
    assert_eq!(count(db, "SELECT count(*) FROM admission_uses").await, 3);
}
async fn no_integration(db: &Database, keys: &[[String; 2]]) {
    let [a, alias_a] = &keys[0];
    let [b, alias_b] = &keys[1];
    let mut first = db.lock(alias_a).await.unwrap();
    assert!(matches!(db.lock(a).await, Err(Error::InProgress)));
    let original = first
        .signup(
            Some("suggested"),
            Some(&Admission::Open),
            false,
            &nonce("a"),
            100,
        )
        .await
        .unwrap();
    assert_eq!(original.account_id, *a);
    assert_eq!(original.step, "completed");
    assert!(original.device.is_none());
    let again = first
        .signup(None, None, false, &nonce("b"), 101)
        .await
        .unwrap();
    assert_eq!(again.id, original.id);
    assert_eq!(
        first
            .signup(None, None, false, &nonce("b"), 101)
            .await
            .unwrap_err(),
        Error::Replay
    );

    let code = db
        .authorize_code(a, Some(alias_b), Some("fixture"), 500)
        .await
        .unwrap();
    let mut other = db.lock(alias_b).await.unwrap();
    let enrolled = other.enroll(a, &code, &nonce("c"), 110).await.unwrap();
    let enrolled_again = other.enroll(a, &code, &nonce("d"), 600).await.unwrap();
    assert_eq!(enrolled, enrolled_again);
    assert_eq!(enrolled.account_id, *a);
    assert_ne!(enrolled.enrollment, original.enrollment);

    let client = db.connect().await.unwrap();
    let sid_before:String=client.query_one("INSERT INTO enrollment_sessions(client_id,enrollment_id) VALUES ('fixture',$1::text::uuid) RETURNING sid::text",
        &[&enrolled.enrollment]).await.unwrap().get(0);
    let removed = first.remove(a, b, &nonce("e"), 120).await.unwrap();
    assert_eq!(removed.step, "completed");
    assert_eq!(
        first.remove(a, b, &nonce("f"), 121).await.unwrap().id,
        removed.id
    );
    assert_eq!(
        first
            .signup(None, Some(&Admission::Open), false, &nonce("g"), 130)
            .await
            .unwrap_err(),
        Error::AccountReserved
    );
    let code2 = db
        .authorize_code(a, Some(alias_a), None, 500)
        .await
        .unwrap();
    let reenrolled = first.enroll(a, &code2, &nonce("h"), 140).await.unwrap();
    assert_ne!(reenrolled.enrollment, original.enrollment);
    other.remove(a, a, &nonce("i"), 150).await.unwrap();
    assert_eq!(
        other.enroll(a, &code, &nonce("j"), 151).await.unwrap_err(),
        Error::CodeInvalid
    );
    let new_b = db.authorize_code(a, Some(b), None, 500).await.unwrap();
    let latest = other.enroll(a, &new_b, &nonce("k"), 152).await.unwrap();
    let sid_after:String=client.query_one("INSERT INTO enrollment_sessions(client_id,enrollment_id) VALUES ('fixture',$1::text::uuid) RETURNING sid::text",
        &[&latest.enrollment]).await.unwrap().get(0);
    assert_ne!(sid_after, sid_before);
    assert_ne!(latest.enrollment, enrolled.enrollment);
    first.remove(a, b, &nonce("retire"), 160).await.unwrap();
    client
        .execute(
            "UPDATE accounts SET state='deactivated' WHERE account_id=$1",
            &[&a],
        )
        .await
        .unwrap();
    assert_eq!(
        first
            .signup(None, None, false, &nonce("after-retirement"), 161)
            .await
            .unwrap_err(),
        Error::AccountReserved
    );

    // A failing statement at the end of each local transaction must undo every earlier mutation.
    let key = &keys[2][0];
    let mut clean = db.lock(key).await.unwrap();
    let mut connection = db.connect().await.unwrap();
    let tx = connection.transaction().await.unwrap();
    nonce("used").claim(&tx, key).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        clean
            .signup(None, Some(&Admission::Open), false, &nonce("used"), 100)
            .await
            .unwrap_err(),
        Error::Replay
    );
    assert!(clean.signup_retry(None).await.unwrap().is_none());
    let new = clean
        .signup(None, Some(&Admission::Open), false, &nonce("ok"), 100)
        .await
        .unwrap();
    assert_eq!(new.account_id, *key);
    let join = &keys[3][0];
    let mut joining = db.lock(join).await.unwrap();
    let code = db.authorize_code(key, None, None, 1000).await.unwrap();
    let tx = connection.transaction().await.unwrap();
    nonce("used").claim(&tx, join).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        joining
            .enroll(key, &code, &nonce("used"), 110)
            .await
            .unwrap_err(),
        Error::Replay
    );
    let ok = joining.enroll(key, &code, &nonce("ok"), 110).await.unwrap();
    assert_eq!(
        joining
            .remove(key, key, &nonce("ok"), 111)
            .await
            .unwrap_err(),
        Error::Replay
    );
    assert_eq!(joining.operation(&ok.id).await.unwrap().key_state, "active");
    assert_eq!(
        joining
            .remove(key, key, &nonce("ok-remove"), 112)
            .await
            .unwrap()
            .step,
        "completed"
    );
}

async fn integration(db: &Database, keys: &[[String; 2]]) {
    let service = Service::default();
    let backend = Backend {
        service: &service,
        request_timeout: Duration::from_secs(2),
        token_lifetime: 300,
    };
    let a = &keys[10][0];
    let mut guard = db.lock(a).await.unwrap();
    backend.available_username("durable").await.unwrap();
    let token = Admission::Issuer {
        issuer: "crash",
        jti: "operation-1",
        reference: Some("owner-ref"),
        limit: 1,
    };
    let op = guard
        .signup(Some("durable"), Some(&token), true, &nonce("start"), 0)
        .await
        .unwrap();
    assert_eq!(op.step, "reserved");
    service.fail_next_write(false);
    assert_eq!(
        guard.advance_one(&op.id, &backend, 1).await.unwrap_err(),
        Error::UpstreamUnavailable
    );
    service.fail_next_write(true);
    assert_eq!(
        guard.advance_one(&op.id, &backend, 2).await.unwrap_err(),
        Error::UpstreamUnavailable
    );
    assert_eq!(
        guard
            .signup(None, None, true, &nonce("retry"), 3)
            .await
            .unwrap()
            .id,
        op.id
    );
    drop(guard);
    let mut guard = db.lock(a).await.unwrap();
    let created = guard.advance_one(&op.id, &backend, 3).await.unwrap();
    let user = service.find_user("durable").await.unwrap().unwrap();
    assert_eq!(created.service_user.as_ref(), Some(&user.0));
    service.fail_next_write(true);
    assert_eq!(
        guard.advance_one(&op.id, &backend, 4).await.unwrap_err(),
        Error::UpstreamUnavailable
    );
    let device = DeviceId(op.device.clone().unwrap());
    let lost = service.find_session(&user, &device).await.unwrap().unwrap();
    let lost_token = service.regenerate(&lost, 300).await.unwrap().token;
    let done = guard.finish(&op.id, &backend, 5).await.unwrap();
    assert_eq!(done.session.as_ref(), Some(&lost.0));
    let credentials = guard.regenerate(a, &backend).await.unwrap();
    assert!(!service.accepts(&lost_token).await.unwrap());
    assert!(service.accepts(&credentials.token).await.unwrap());
    assert_eq!(service.device_exists(&user, &device).await, Ok(true));

    let b = &keys[11][0];
    let code = db.authorize_code(a, None, None, 500).await.unwrap();
    let mut added = db.lock(b).await.unwrap();
    let add = added.enroll(a, &code, &nonce("add"), 110).await.unwrap();
    assert_eq!(
        added
            .enroll(a, "wrong", &nonce("x"), 110)
            .await
            .unwrap_err(),
        Error::Conflict
    );
    service.fail_next_write(true);
    assert_eq!(
        added.advance_one(&add.id, &backend, 111).await.unwrap_err(),
        Error::UpstreamUnavailable
    );
    let added_done = added.finish(&add.id, &backend, 112).await.unwrap();
    assert_ne!(added_done.session, done.session);
    let remove = guard.remove(a, b, &nonce("remove"), 120).await.unwrap();
    assert!(matches!(
        guard.regenerate(a, &backend).await,
        Err(Error::KeyNotEnrolled)
    ));
    for step in ["session_revoked", "device_removed"] {
        service.fail_next_write(true);
        assert_eq!(
            guard
                .advance_one(&remove.id, &backend, 121)
                .await
                .unwrap_err(),
            Error::UpstreamUnavailable
        );
        assert_eq!(
            guard
                .advance_one(&remove.id, &backend, 122)
                .await
                .unwrap()
                .step,
            step
        );
    }
    assert!(
        db.stalled(130, 100)
            .await
            .unwrap()
            .iter()
            .any(|(_, id)| id == &remove.id)
    );
    guard
        .reconcile(&remove.id, &backend, 131, 1000)
        .await
        .unwrap();
    assert!(!service.accepts(&credentials.token).await.unwrap());
    assert!(!service.device_exists(&user, &device).await.unwrap());
    assert!(matches!(
        guard
            .signup(None, None, true, &nonce("no-reclaim"), 140)
            .await,
        Err(Error::AccountReserved)
    ));
    assert_eq!(
        added.regenerate(a, &backend).await.unwrap().device.0,
        added_done.device.unwrap()
    );

    // Abandon a reserved signup after a committed upstream session write was lost.
    let abandoned_key = &keys[12][0];
    let mut abandoned = db.lock(abandoned_key).await.unwrap();
    let issuer = Admission::Issuer {
        issuer: "abandoned",
        jti: "spent",
        reference: Some("keep-provenance"),
        limit: 1,
    };
    let abandoned_op = abandoned
        .signup(Some("abandoned"), Some(&issuer), true, &nonce("start"), 0)
        .await
        .unwrap();
    abandoned
        .advance_one(&abandoned_op.id, &backend, 1)
        .await
        .unwrap();
    service.fail_next_write(true);
    assert_eq!(
        abandoned
            .advance_one(&abandoned_op.id, &backend, 2)
            .await
            .unwrap_err(),
        Error::UpstreamUnavailable
    );
    abandoned
        .reconcile(&abandoned_op.id, &backend, 3, 20)
        .await
        .unwrap();
    assert_eq!(
        abandoned.operation(&abandoned_op.id).await.unwrap().step,
        "account_created"
    );
    abandoned
        .reconcile(&abandoned_op.id, &backend, 99, 20)
        .await
        .unwrap();
    let cleaned = abandoned.operation(&abandoned_op.id).await.unwrap();
    assert_eq!(cleaned.step, "abandoned");
    let user = ServiceUser(cleaned.service_user.unwrap());
    assert_eq!(service.user_state(&user).await, Ok(AccountState::Locked));
    assert!(
        !service
            .device_exists(&user, &DeviceId(cleaned.device.unwrap()))
            .await
            .unwrap()
    );
    assert!(
        service
            .regenerate(&SessionId(cleaned.session.unwrap()), 300)
            .await
            .is_err()
    );
    assert_eq!(
        count(
            db,
            "SELECT used FROM signup_counters WHERE identity='abandoned'"
        )
        .await,
        1
    );
    assert_eq!(count(db,"SELECT count(*) FROM accounts WHERE admission_ref='keep-provenance' AND state='abandoned'").await,1);
    assert!(matches!(
        abandoned.signup(None, None, true, &nonce("no"), 100).await,
        Err(Error::AccountReserved)
    ));
}

async fn protected_adoption(db: &Database, keys: &[[String; 2]]) {
    let service = Service::default();
    let backend = Backend {
        service: &service,
        request_timeout: Duration::from_millis(100),
        token_lifetime: 300,
    };
    let mut guard = db.lock(&keys[13][0]).await.unwrap();
    let op = guard
        .signup(
            Some("collision"),
            Some(&Admission::Open),
            true,
            &nonce("reserve"),
            100,
        )
        .await
        .unwrap();
    assert_eq!(op.account_id, keys[13][0]); // P-256 original signer
    service.delay_next_lookup(Duration::from_secs(2));
    assert_eq!(
        guard.advance_one(&op.id, &backend, 101).await.unwrap_err(),
        Error::UpstreamUnavailable
    );
    service.fail_next_write(true);
    assert_eq!(
        guard.advance_one(&op.id, &backend, 102).await.unwrap_err(),
        Error::UpstreamUnavailable
    );
    let orphan = service.find_user("collision").await.unwrap().unwrap();
    let mut holder = db.lock(&keys[14][0]).await.unwrap();
    let other = holder
        .signup(
            Some("holder"),
            Some(&Admission::Open),
            true,
            &nonce("reserve"),
            100,
        )
        .await
        .unwrap();
    let client = db.connect().await.unwrap();
    client
        .execute(
            "UPDATE accounts SET service_user=$1 WHERE account_id=$2",
            &[&orphan.0, &other.account_id],
        )
        .await
        .unwrap();
    assert_eq!(
        guard.advance_one(&op.id, &backend, 103).await.unwrap_err(),
        Error::Conflict
    );
    assert_eq!(guard.operation(&op.id).await.unwrap().step, "reserved");
    client
        .execute(
            "UPDATE accounts SET service_user=NULL WHERE account_id=$1",
            &[&other.account_id],
        )
        .await
        .unwrap();
    guard.advance_one(&op.id, &backend, 104).await.unwrap();
    service.fail_next_write(true);
    assert_eq!(
        guard.advance_one(&op.id, &backend, 105).await.unwrap_err(),
        Error::UpstreamUnavailable
    );
    let device = DeviceId(op.device.clone().unwrap());
    let session = service
        .find_session(&orphan, &device)
        .await
        .unwrap()
        .unwrap();
    client
        .execute(
            "UPDATE enrollments SET service_session=$1 WHERE enrollment_id=$2::text::uuid",
            &[&session.0, &other.enrollment],
        )
        .await
        .unwrap();
    assert_eq!(
        guard.advance_one(&op.id, &backend, 106).await.unwrap_err(),
        Error::Conflict
    );
    assert_eq!(
        guard.operation(&op.id).await.unwrap().step,
        "account_created"
    );
    assert_eq!(
        service.find_session(&orphan, &device).await.unwrap(),
        Some(session)
    );
}

async fn concurrent_enrollment(db: &Database, keys: &[[String; 2]]) {
    let account = &keys[2][0];
    let code = db.authorize_code(account, None, None, 900).await.unwrap();
    let mut a = db.lock(&keys[15][0]).await.unwrap();
    let mut b = db.lock(&keys[16][0]).await.unwrap();
    let n = nonce("code-race");
    let (a, b) = tokio::join!(
        a.enroll(account, &code, &n, 200),
        b.enroll(account, &code, &n, 200)
    );
    assert!(matches!(
        (a, b),
        (Ok(_), Err(Error::CodeInvalid)) | (Err(Error::CodeInvalid), Ok(_))
    ));
}

#[tokio::test]
#[ignore = "requires the dedicated database created by scripts/check stack --phase P3"]
async fn durable_operations() {
    let (db, keys) = fixtures();
    db.migrate().await.unwrap();
    db.migrate().await.unwrap();
    race_nonce(&db, &keys[20][0]).await;
    races(&db, &keys).await;
    no_integration(&db, &keys).await;
    integration(&db, &keys).await;
    protected_adoption(&db, &keys).await;
    concurrent_enrollment(&db, &keys).await;
    assert_eq!(
        count(&db, "SELECT count(*) FROM siwk_migrations WHERE version=1").await,
        1
    );
    assert_eq!(count(&db,"SELECT count(*) FROM information_schema.columns WHERE table_schema='public' AND column_name IN ('token','access_token','refresh_token','enrollment_code')").await,0);
}

#[tokio::test]
#[ignore = "runs after the same disposable PostgreSQL server restarts"]
async fn restart_preserves_reservations() {
    let (db, keys) = fixtures();
    db.migrate().await.unwrap();
    let guard = db.lock(&keys[0][1]).await.unwrap();
    assert_eq!(
        guard.signup_retry(None).await.unwrap_err(),
        Error::AccountReserved
    );
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM admission_uses WHERE issuer='abandoned'"
        )
        .await,
        1
    );
}
