"""Complete provider and unmodified Keycloak using fresh signups and a real enrollment."""
import subprocess
import sys
subprocess.run([sys.executable,"deploy/local/keycloak/proof.py","--provider"],check=True)
from flows import run
run()
from release_image import validate
validate()
