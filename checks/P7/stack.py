"""Real TLS provider, native signer API and separate processes sharing SQLite."""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"P6A"))
from local_stack import Instance,ROOT
from environment import configure
subprocess.run(["cargo","build","--locked","--bin","device-client"],check=True)
instance=Instance()
try:
    with tempfile.TemporaryDirectory(dir=ROOT/".local") as tmp:
        work=Path(tmp)
        port=configure(instance,work)
        subprocess.run(["node","checks/P4/issuer.mjs",work],check=True)
        shutil.copyfile(work/"admission-keys",instance.state/"admission-keys")
        instance.env["SESSION_TTL"]="12"
        instance.up("issuer")
        env=dict(os.environ,NODE_EXTRA_CA_CERTS=str(work/"ca.pem"))
        subprocess.run(["node","checks/P7/probe.mjs",work,str(instance.peer),str(instance.admin),instance.issuer,instance.state/"admin-credential"],env=env,check=True)
finally:
    instance.stack("clean")
