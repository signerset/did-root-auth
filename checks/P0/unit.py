"""P0-01 runs through build/fmt/lint. Exercise P0-02 through P0-05 here."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)

def require(value, message):
    if not value:
        sys.exit(message)

for task in ("build", "fmt", "lint", "unit", "conformance", "stack", "acceptance", "ci"):
    empty = subprocess.run(["scripts/check", task, "--phase", "P999"], capture_output=True)
    require(empty.returncode == 3 and b"no tests" in empty.stdout, f"P0-02: {task}")

run("cargo", "test", "--locked", "-p", "did-login", "p0_03_")
env = os.environ.copy()
env.pop("DID_LOGIN_ISSUER", None)
missing = subprocess.run(["cargo", "run", "--locked", "--quiet", "--bin", "check-config"],
                         env=env, capture_output=True)
require(missing.returncode != 0 and b"DID_LOGIN_ISSUER" in missing.stderr, "P0-03: missing issuer")
env["DID_LOGIN_ISSUER"] = "https://login.example.org"
run("cargo", "run", "--locked", "--quiet", "--bin", "check-config", env=env)

for path in [".local/credentials", ".env", ".env.local", "secret.pem", "secret.key", "test.sqlite-wal"]:
    run("git", "check-ignore", "-q", "--no-index", path)
# Include untracked deliverables on unborn branches. Exclude working credentials and build output.
paths = run("git", "ls-files", "-c", "-o", "--exclude-standard", "-z", capture_output=True).stdout
with tempfile.TemporaryDirectory() as directory:
    for raw in filter(None, paths.split(b"\0")):
        source = Path(os.fsdecode(raw))
        if source.is_symlink():
            sys.exit(f"P0-04: review symlink before scanning {source}")
        if source.is_file():
            dest = Path(directory) / source
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, dest)
    run("gitleaks", "dir", "--no-banner", "--redact=100", directory)

workflow = Path(".github/workflows/ci.yml")
run("actionlint", str(workflow))
commands = [line.strip()[5:] for line in workflow.read_text().splitlines() if line.strip().startswith("run: ")]
require(commands == ["scripts/ci-tools", "scripts/check ci"], "P0-05: unexpected workflow commands")
for command in commands:
    require(command in Path("README.md").read_text(), f"P0-05: undocumented command {command}")
print("P0-02 through P0-05 passed")
