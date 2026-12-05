from pathlib import Path
import subprocess
import tempfile

subprocess.run(["cargo","test","--locked","-p","did-login","p6a_subject_known_answers"],check=True)

# Public synthetic vector. The operator command never displays private input.
with tempfile.TemporaryDirectory() as tmp:
    manifest = Path(tmp) / "generation-1.check"
    def invoke(action, key, issuer="https://op.example"):
        return subprocess.run(["scripts/subject-secret-check", action, issuer, manifest],
                              input=key, capture_output=True)

    original = bytes(range(32))
    assert invoke("record", original).returncode == 0
    assert manifest.read_text().strip() == "8dda6cc42712af678ffeaf7b108162413c86b97c2a809f2171bed5808a3f3cad"
    assert invoke("verify", bytes(range(32))).returncode == 0
    assert invoke("record", bytes(32)).returncode != 0
    for wrong in (bytes(32), original[:-1], original + b"x"):
        result = invoke("verify", wrong)
        assert result.returncode != 0 and wrong not in result.stdout + result.stderr
    assert invoke("verify", original, "https://other.example").returncode != 0
