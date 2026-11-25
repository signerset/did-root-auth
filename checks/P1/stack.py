"""P1-01/P1-02. Start twice, probe the integration peer and check external pins."""
from pathlib import Path
import re
import subprocess
from urllib.request import urlopen

for _ in range(2):
    subprocess.run(["deploy/local/stack","up"],check=True)
    with urlopen("http://127.0.0.1:18981/health",timeout=5) as response:
        assert response.read()==b"ready"
compose=Path("deploy/local/compose.yaml").read_text()
dockerfile=Path("deploy/local/Dockerfile").read_text()
images=re.findall(r"^\s*image:\s*(\S+)",compose,re.M)+re.findall(r"^FROM\s+(\S+)",dockerfile,re.M)
assert images and all(re.fullmatch(r"[^@\s]+:[^@:]+@sha256:[0-9a-f]{64}",image) for image in images)
print("P1-01/P1-02 passed")
