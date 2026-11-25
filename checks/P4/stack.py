"""P4 public routes, using two independent PostgreSQL databases and a real peer."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from local_stack import Instance

with tempfile.TemporaryDirectory() as private:
    private=Path(private)
    subprocess.run(["node","checks/P4/issuer.mjs",private],check=True)
    for standalone in (False,True):
        stack=Instance(standalone)
        try:
            shutil.copyfile(private/"admission-keys",stack.state/"admission-keys")
            def probe(scenario):
                stack.probe("checks/P4/probe.mjs",scenario,private)
            if not standalone:
                stack.up("open")
                probe("integrated")
                stack.restart()
                probe("resume")
                did=json.loads((private/"resume.json").read_text())["did"]
                for state in ("locked","pending","deactivated"):
                    stack.sql("UPDATE accounts SET state=:'state' WHERE account_id=:'did';",{"state":state,"did":did})
                    probe(state)
                stack.sql("UPDATE accounts SET state='active' WHERE account_id=:'did'; UPDATE enrollments SET state='removed' WHERE did=:'did';",{"did":did})
                probe("removed")
                stack.sql("UPDATE accounts SET state='deactivated' WHERE account_id=:'did';",{"did":did})
                probe("retired")
                stack.sql("UPDATE accounts SET state='abandoned' WHERE account_id=:'did'; UPDATE enrollments SET state='abandoned' WHERE did=:'did';",{"did":did})
                probe("abandoned")
                stack.verify_credentials()
                stack.up("")
                before=stack.sql("SELECT count(*) FROM accounts;")
                probe("closed")
                assert stack.sql("SELECT count(*) FROM accounts;")==before
                stack.up("open",rate=1)
                probe("rate")
            stack.up("issuer")
            probe("standalone" if standalone else "issuer")
            assert stack.sql("SELECT count(*) FROM admission_uses WHERE issuer='test-ed25519';")=="3"
            assert stack.sql("SELECT count(*) FROM accounts WHERE admission_ref='reference-p256';")=="1"
        finally:
            stack.stack("clean")
print("P4 issuer and development profiles passed; operator-deferred OMATrust cases unexecuted")
