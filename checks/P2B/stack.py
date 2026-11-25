"""MVP §7.12 and AC-12 feasibility; real Keycloak, fixture-only state."""
import subprocess
import sys
subprocess.run([sys.executable,"deploy/local/keycloak/proof.py"],check=True)
