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
        test("durable_operations")
        docker("restart",container,stdout=subprocess.DEVNULL)
        ready()
        test("restart_preserves_reservations")
    finally:
        docker("rm","--force","--volumes",container,stdout=subprocess.DEVNULL)
