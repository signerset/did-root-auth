"""P5 device-management checks with real signed requests and a separate service."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from local_stack import Instance

with tempfile.TemporaryDirectory() as private:
    private=Path(private)
    for standalone in (False,True):
        stack=Instance(standalone)
        try:
            stack.up("open")
            if standalone:
                stack.probe("checks/P5/probe.mjs","standalone",private)
                continue
            stack.probe("checks/P5/probe.mjs","initial",private)
            fixture=json.loads((private/"keys.json").read_text())
            # Set only this synthetic code's clock boundary. Retain the original credential.
            digest=base64.urlsafe_b64encode(hashlib.sha256(fixture["exp"].encode()).digest()).decode().rstrip("=")
            verifier=stack.sql("SELECT verifier FROM enrollment_codes WHERE verifier=:'digest';",{"digest":digest})
            assert verifier==digest
            stack.sql("UPDATE enrollment_codes SET expires_at=0 WHERE verifier=:'digest';",{"digest":digest})
            subprocess.run(["docker","exec",stack.project+"-did-login-1","/usr/local/bin/test-peer","--reconcile-fixture"],check=True)
            stack.probe("checks/P5/probe.mjs","reconciled",private)
            stack.sql("UPDATE accounts SET state='locked' WHERE account_id=:'did';",{"did":fixture["a"]["did"]})
            stack.probe("checks/P5/probe.mjs","locked",private)
        finally:
            stack.stack("clean")
