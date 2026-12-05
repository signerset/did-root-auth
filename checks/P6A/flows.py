from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from local_stack import Instance,ROOT
from environment import configure

def exercise(instance,scenario,work):
    env=dict(os.environ,NODE_EXTRA_CA_CERTS=str(work/"ca.pem"),TEST_PG=instance.project+"-postgres-1")
    subprocess.run(["node","checks/P6A/probe.mjs",scenario,work,str(instance.port),str(instance.admin),instance.issuer,instance.state/"admin-credential"],env=env,check=True)
def run():
    subprocess.run(["npm","ci","--ignore-scripts","--no-audit","--no-fund","--prefix","checks/P6A"],check=True)
    for standalone in (True,False):
        instance=Instance(standalone)
        with tempfile.TemporaryDirectory(dir=ROOT/".local") as tmp:
            work=Path(tmp)
            configure(instance,work)
            try:
                instance.up("open")
                exercise(instance,"standalone" if standalone else "integrated",work)
                # Exercise the operator checker on this stack's generated fixture key.
                # Keep the recovery copy binary and private; the manifest is independent.
                check = [str(ROOT/"scripts/subject-secret-check")]
                manifest = work/"generation-1.check"
                copy = work/"offline.subject"
                original = subprocess.check_output(["docker", "exec", instance.project+"-did-login-1",
                    "cat", "/var/lib/did-login/subject.secret"])
                subprocess.run([*check, "record", instance.issuer, manifest], input=original, check=True)
                with copy.open("xb") as output:
                    copy.chmod(0o600)
                    output.write(original)
                with copy.open("rb") as recovered:
                    subprocess.run([*check, "verify", instance.issuer, manifest], stdin=recovered, check=True)
                subprocess.run(["docker","exec",instance.project+"-did-login-1","sh","-c",
                    "umask 077 && head -c 32 /dev/urandom > /var/lib/did-login/subject.next && mv /var/lib/did-login/subject.next /var/lib/did-login/subject.secret"],check=True)
                instance.restart()
                exercise(instance,"restart",work)
                exercise(instance,"collision",work)
                c=json.loads((work/"collision").read_text())
                # Deliberately occupy the candidate subject inside its own namespace.
                # Only disposable test data is replaced; the next issuance must fail closed.
                instance.sql("DELETE FROM oidc_subjects WHERE namespace='pairwise' AND sector='pair' AND account_id IN (:'other',:'did'); INSERT INTO oidc_subjects VALUES (:'other','pairwise','pair',:'sub');",{"other":c["other"],"did":c["did"],"sub":c["sub"]})
                exercise(instance,"collided",work)
                instance.env.update(REQUIRE_LOGOUT="true",REQUEST_TTL="2",CODE_TTL="2")
                instance.up("open")
                exercise(instance,"required",work)
            finally:
                instance.stack("clean")
if __name__=="__main__":
    run()
