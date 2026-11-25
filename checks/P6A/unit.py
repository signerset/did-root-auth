import subprocess
subprocess.run(["cargo","test","--locked","-p","did-login","p6a_subject_known_answers"],check=True)
