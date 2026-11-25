import subprocess
subprocess.run(["cargo","test","--locked","-p","did-login-client"],check=True)
