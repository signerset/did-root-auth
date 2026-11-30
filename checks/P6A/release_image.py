"""Smoke the standalone release binary and its persistent private store."""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from urllib.error import URLError
from urllib.request import urlopen


def validate():
    tag = "did-root-auth-local:release-check"
    subprocess.run(["docker","build","-t",tag,"-f","deploy/Dockerfile","."],check=True)
    project = "siwk-release-" + secrets.token_hex(6)
    issuer = "https://" + project + ".siwk.test"
    with tempfile.TemporaryDirectory() as directory, socket.socket() as sock:
        root = Path(directory)
        for name in ("postgres-password","admin-credential","admission-keys"):
            path = root / name
            path.write_text("[]" if name == "admission-keys" else secrets.token_hex(32))
            path.chmod(0o444)
        sock.bind(("127.0.0.1",0))
        port = sock.getsockname()[1]
        sock.close()
        env = dict(os.environ,STATE=directory,ISSUER=issuer,PORT=str(port),ADMIN_PORT="0")
        override = root / "release.json"
        override.write_text(json.dumps({"services":{"did-login":{"image":tag,"healthcheck":{"disable":True}}}}))
        compose = ["docker","compose","-p",project,"-f","deploy/local/compose.yaml","-f",str(override)]
        def run(*args):
            subprocess.run(compose+list(args),env=env,check=True)
        def discovery():
            for _ in range(100):
                try:
                    with urlopen(f"http://127.0.0.1:{port}/.well-known/openid-configuration",timeout=2) as resp:
                        return json.load(resp)
                except (OSError, URLError):
                    time.sleep(0.3)
            raise RuntimeError("release provider discovery unavailable")
        try:
            run("up","--no-build","-d")
            assert discovery()["issuer"] == issuer
            run("restart","did-login")
            assert discovery()["issuer"] == issuer
        finally:
            run("down","--volumes","--remove-orphans")
    print("Standalone release binary served discovery before and after restart",flush=True)


if __name__ == "__main__":
    validate()
