import subprocess
subprocess.run(["cargo","test","--locked","-p","did-login","p5_extension_collision"],check=True)
