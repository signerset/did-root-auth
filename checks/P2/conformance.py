"""P2-01 to P2-14, SIWK §3.1–3.2 and MVP §6, AC-2."""
import subprocess

subprocess.run(["cargo","test","--locked","-p","did-sig","--lib"],check=True)
