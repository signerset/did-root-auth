"""Isolated operator API, recovery, issuer policy, scheduled and on-demand reconciliation."""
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
            stack.env.update(RECONCILE_TICK="1",RECONCILE_IDLE="3",ABANDON_AFTER="4")
            stack.up("approval,issuer")
            if not standalone:
                refused=subprocess.run(["docker","exec","-e","TEST_DECLINE_LOCK_CONTRACT=1",stack.project+"-did-login-1",
                    "/usr/local/bin/test-peer"],capture_output=True,timeout=8)
                assert refused.returncode and b"rejects locked sessions" in refused.stderr
            subprocess.run(["node","checks/P6/probe.mjs","standalone" if standalone else "integrated",private,str(stack.port),
                       str(stack.peer),stack.issuer,str(stack.admin),stack.state/"admin-credential"],check=True)
        finally:
            stack.stack("clean")
