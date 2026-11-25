from pathlib import Path
import secrets
import socket
import subprocess

def configure(instance,root):
    tls=root/"tls"
    tls.mkdir()
    (root/"rp").mkdir()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    def openssl(*args):
        subprocess.run(["openssl",*args],cwd=root,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=SIWK local validation CA",
            "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout","ca.key","-out","ca.pem")
    openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-keyout","tls/key.pem","-out","server.csr")
    (root/"extensions").write_text("basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:127.0.0.1,DNS:localhost,DNS:rp.siwk.test\nextendedKeyUsage=serverAuth\n")
    openssl("x509","-req","-days","1","-set_serial","2","-in","server.csr","-CA","ca.pem","-CAkey","ca.key","-extfile","extensions","-out","tls/cert.pem")
    (tls/"nginx.conf").write_text("""events {} http {
      access_log off; error_log /dev/stderr crit;
      ssl_certificate /tls/cert.pem; ssl_certificate_key /tls/key.pem;
      server {listen 443 ssl default_server; server_name 127.0.0.1;
        location = /authorize {
          default_type application/json;
          if ($arg_fixture_issuer = foreign) {return 200 '{"issuer":"https://foreign.invalid","client_id":"service","request_id":"never-sign"}';}
          proxy_pass http://did-login:8080;
        }
        location / {proxy_pass http://did-login:8080;}}
      server {listen 443 ssl; server_name rp.siwk.test localhost; location / {proxy_pass http://validation-rp:8080;}}
    }""")
    instance.issuer=f"https://127.0.0.1:{port}"
    instance.env.update(VALIDATION=str(root),VALIDATION_PORT=str(port),SIWK_STACK_ISSUER=instance.issuer,BASE_URL=instance.issuer+"/provider")
    return port
