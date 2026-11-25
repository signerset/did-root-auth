"""MVP §16, AC-4. Verify the suite on conforming and defective integrations."""
import subprocess
subprocess.run(["cargo","test","--locked","-p","test-integration","p1_"],check=True)
