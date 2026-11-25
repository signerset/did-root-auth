"""Run deterministic issuer vectors through the actual Rust admission verifier."""
import json
import subprocess
command=["cargo","build","--locked","--bin","check-admission","--message-format=json"]
artifacts=subprocess.check_output(command,text=True).splitlines()
exe=next(m["executable"] for m in map(json.loads,artifacts) if m.get("executable") and m["target"]["name"]=="check-admission")
subprocess.run(["node","checks/P2A/issuer.mjs",exe],check=True)
