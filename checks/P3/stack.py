"""Exercise the storage adapter against an isolated, restartable PostgreSQL instance."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

image = "postgres:17.7-bookworm@sha256:86e0b703649d7a792bd9243ee28afc9d8f7c6b2b5638077c9d6882d4d472bbfd"
container = "siwk-p3-" + secrets.token_hex(8)

def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=True, **kwargs)

def ready():
    for _ in range(60):
        result = subprocess.run(["docker","exec",container,"pg_isready","-h","127.0.0.1","-U","postgres"],capture_output=True)
        if result.returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError("temporary PostgreSQL did not become ready")

parent=Path(".local").resolve()
parent.mkdir(mode=0o700,exist_ok=True)
with tempfile.TemporaryDirectory(dir=parent,prefix="storage-") as directory:
    password=secrets.token_hex(32)
    secret=Path(directory)/"password"
    secret.write_text(password)
    secret.chmod(0o444)  # The parent is private, and postgres drops UID before reading this mount.
    keys=json.loads(subprocess.check_output(["node","-e","""
        const {generateKeyPairSync}=require('node:crypto');
        const keys=Array.from({length:24},(_,i)=>{
          const pair=i%2?generateKeyPairSync('ec',{namedCurve:'P-256'}):generateKeyPairSync('ed25519');
          const {crv,kty,x,y}=pair.publicKey.export({format:'jwk'});
          return [JSON.stringify({crv,kty,x,y}),JSON.stringify({kty,x,y,crv,kid:'alternate'})]
            .map(s=>'did:jwk:'+Buffer.from(s).toString('base64url'));
        });
        console.log(JSON.stringify(keys));
    """],text=True))
    docker("run","--detach","--name",container,"--publish","127.0.0.1::5432",
        "--mount",f"type=bind,src={secret},dst=/run/pg-password,readonly",
        "--env","POSTGRES_PASSWORD_FILE=/run/pg-password","--env","POSTGRES_INITDB_ARGS=--locale=C --encoding=UTF8",image,
        stdout=subprocess.DEVNULL)
    try:
        ready()
        def test(name):
            mapped=docker("port",container,"5432/tcp",capture_output=True,text=True).stdout.strip()
            port=mapped.split(":")[-1]
            env=dict(os.environ,SIWK_TEST_DB_PORT=port,SIWK_TEST_DB_PASSWORD=password,SIWK_TEST_KEYS=json.dumps(keys))
            subprocess.run(["cargo","test","--locked","-p","test-clients","--test","persistence",name,
                            "--","--exact","--ignored","--nocapture"],env=env,check=True)
        # Start with the released schema and an issuer-admitted account. Run the
        # normal storage migration twice and restart the same database below.
        sql_dir = Path("crates/did-login/migrations")
        baseline = sorted(sql_dir.glob("00[1-5]_*.sql"))
        assert [int(f.name[:3]) for f in baseline] == list(range(1, 6))
        def sql(statement):
            return docker("exec", "-i", container, "psql", "-XAtq", "-U", "postgres",
                          "-v", "ON_ERROR_STOP=1", "-v", "account=" + keys[-1][0],
                          input=statement, text=True, capture_output=True).stdout.strip()
        sql("\n".join(f.read_text() for f in baseline) + """
            CREATE TABLE siwk_migrations (version integer PRIMARY KEY);
            INSERT INTO siwk_migrations SELECT generate_series(1,5);
            INSERT INTO accounts(account_id,integrated,state,admission_mode,admission_issuer)
              VALUES (:'account',false,'active','issuer','test-issuer');
            INSERT INTO oidc_subjects VALUES (:'account','pairwise','mas.example',repeat('a',64));
        """)
        test("durable_operations")
        test("evaluation_completion_contention")
        docker("restart",container,stdout=subprocess.DEVNULL)
        ready()
        test("restart_preserves_reservations")
        assert sql("""SELECT a.state, a.admission_mode, a.admission_issuer, a.admission_evaluated_at IS NULL, s.subject
                      FROM accounts a JOIN oidc_subjects s USING(account_id)
                      WHERE a.account_id=:'account' AND s.namespace='pairwise' AND s.sector='mas.example'""") == (
                          "active|issuer|test-issuer|t|" + "a" * 64)
        assert sql("SELECT string_agg(slot::text, ',' ORDER BY slot) FROM signup_evaluation_slots") == "1,2,3,4"
        assert sql("SELECT count(*) FROM siwk_migrations WHERE version=6") == "1"
        print("Issuer admission and stored pairwise subject survived the 005 upgrade and restart.")
    finally:
        docker("rm","--force","--volumes",container,stdout=subprocess.DEVNULL)
