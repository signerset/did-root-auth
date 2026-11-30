"""P2B. Real TLS, RFC 6265 cookies, provider signatures, Keycloak broker and PKCE."""
import argparse
import base64
import hashlib
import http.client
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import (build_opener, HTTPRedirectHandler, HTTPCookieProcessor,
                            HTTPSHandler, ProxyHandler, Request)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ISS = "https://issuer.siwk.test:18984"
KC = "https://kc.siwk.test:18984"
CALLBACK = "http://127.0.0.1:49720/callback?app=proof"
BROKER = KC+"/realms/proof/broker/siwk/endpoint"
AUTH = KC+"/realms/proof/protocol/openid-connect"

def require(value,message):
    if not value:
        raise RuntimeError(message)

def challenge(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")

class ManualRedirects(HTTPRedirectHandler):
    def redirect_request(self,*args):
        return None

class LocalConnection(http.client.HTTPSConnection):
    def connect(self):
        require(self.host in ("kc.siwk.test","issuer.siwk.test") and self.port==18984,"unexpected TLS destination")
        self._create_connection=lambda addr,timeout,source: socket.create_connection(("127.0.0.1",18984),timeout,source)
        super().connect()

class LocalTLS(HTTPSHandler):
    def https_open(self,req):
        return self.do_open(LocalConnection,req,context=self._context)

class Agent:
    def __init__(self,directory):
        self.dir=directory
        self.opener=build_opener(ProxyHandler({}),ManualRedirects(),HTTPCookieProcessor(http.cookiejar.CookieJar()),
            LocalTLS(context=ssl.create_default_context(cafile=str(directory/"ca.pem"))))
        self.public=json.loads((directory/"public.json").read_text())
    def request(self,url,method="GET",form=None,body=None,headers=None,expected=(200,)):
        require(urlsplit(url).scheme=="https","non-HTTPS network request")
        headers=dict(headers or {})
        if form is not None:
            body=urlencode(form).encode()
            headers["Content-Type"]="application/x-www-form-urlencoded"
        req=Request(url,method=method,data=body,headers=headers)
        try:
            response=self.opener.open(req,timeout=15)
        except HTTPError as exc:
            response=exc
        with response:
            status=response.status
            path=urlsplit(url).path
            require(status in expected,f"{method} {path} returned {status}")
            return response.read(),response.headers,status
    def signed(self,info,suite):
        require(info["issuer"]==ISS and info["client_id"]=="keycloak","issuer/client mismatch")
        index={"ed25519":0,"p256":1}[suite]
        body=json.dumps({"version":"1","type":"AuthorizeRequest","audience":ISS,"did":self.public["devices"][index],
              "account_id":self.public["account"],"request_id":info["request_id"]},separators=(",",":")).encode()
        return self.sign_body(suite,"/did-root-auth/v1/authorize",body)
    def sign_body(self,suite,path,body):
        result=subprocess.run(["node",HERE/"fixture.mjs","sign",self.dir,suite,path],input=body,capture_output=True,check=True)
        return body,{"Content-Type":"application/json",**json.loads(result.stdout)}
    def enroll(self):
        def post(suite,route,kind,fields):
            did=self.public["devices"][0 if suite=="ed25519" else 1]
            path="/did-root-auth/v1/"+route
            body=json.dumps(dict(version="1",type=kind,did=did,audience=ISS,**fields),separators=(",",":")).encode()
            payload,headers=self.sign_body(suite,path,body)
            data,_,_=self.request(ISS+path,"POST",body=payload,headers=headers)
            return json.loads(data)
        account=self.public["account"]
        require(post("ed25519","register","RegisterRequest",{})["account_id"]==account,"signup mismatch")
        value=post("ed25519","keys/authorize","KeyAuthorizationRequest",dict(account_id=account,new_did=self.public["devices"][1]))
        require(post("p256","keys/enroll","KeyEnrollmentRequest",dict(account_id=account,enrollment_code=value["enrollment_code"]))["account_id"]==account,"enrollment mismatch")
    def signin(self,suite):
        verifier=secrets.token_urlsafe(48)
        state=secrets.token_urlsafe(24)
        q={"client_id":"probe","response_type":"code","scope":"openid profile","redirect_uri":CALLBACK,
           "code_challenge_method":"S256","code_challenge":challenge(verifier),"state":state,
           "nonce":secrets.token_urlsafe(24),"kc_idp_hint":"siwk"}
        url=AUTH+"/auth?"+urlencode(q)
        for _ in range(15):
            target=urlsplit(url)
            if target.scheme=="http":
                require(target._replace(query="",fragment="").geturl()==CALLBACK.split("?")[0] and not target.fragment,"unexpected callback")
                query=parse_qs(target.query)
                require(query.get("app")==["proof"] and query.get("state")==[state] and len(query.get("code",[]))==1,"invalid callback")
                data,_,_=self.request(AUTH+"/token","POST",form={"grant_type":"authorization_code","code":query["code"][0],
                                     "redirect_uri":CALLBACK,"client_id":"probe","code_verifier":verifier})
                tokens=json.loads(data)
                data,_,_=self.request(AUTH+"/userinfo",headers={"Authorization":"Bearer "+tokens["access_token"]})
                return json.loads(data)["sub"]
            if target._replace(query="",fragment="").geturl()==ISS+"/authorize":
                data,_,_=self.request(url,headers={"Accept":"application/json"})
                info=json.loads(data)
                payload,headers=self.signed(info,suite)
                data,_,_=self.request(ISS+"/did-root-auth/v1/authorize","POST",body=payload,headers=headers)
                url=json.loads(data)["redirect_to"]
            else:
                require(target.hostname=="kc.siwk.test","unexpected redirect")
                _,headers,code=self.request(url,expected=(302,303,307,308,200))
                require(code!=200,"interactive Keycloak page at "+target.path)
                from urllib.parse import urljoin
                url=urljoin(url,headers["Location"])
        raise RuntimeError("redirect limit")
    def negative(self):
        verifier=secrets.token_urlsafe(48)
        q={"client_id":"keycloak","scope":"openid","redirect_uri":BROKER,"response_type":"code",
           "code_challenge":challenge(verifier),"code_challenge_method":"S256"}
        self.request(ISS+"/authorize?"+urlencode(dict(q,redirect_uri=ISS+"/unregistered")),headers={"Accept":"application/json"},expected=(400,))
        data,_,_=self.request(ISS+"/authorize?"+urlencode(q),headers={"Accept":"application/json"})
        payload,headers=self.signed(json.loads(data),"ed25519")
        endpoint=ISS+"/did-root-auth/v1/authorize"
        self.request(endpoint,"POST",body=payload+b" ",headers=headers,expected=(401,))
        data,_,_=self.request(endpoint,"POST",body=payload,headers=headers)
        code=parse_qs(urlsplit(json.loads(data)["redirect_to"]).query)["code"][0]
        self.request(endpoint,"POST",body=payload,headers=headers,expected=(401,403))
        secret=json.loads((self.dir/"issuer/peer.json").read_text())["secret"]
        auth={"Authorization":"Basic "+base64.b64encode(("keycloak:"+secret).encode()).decode()}
        form={"grant_type":"authorization_code","code":code,"redirect_uri":BROKER,"code_verifier":verifier}
        token=ISS+"/oauth/token"
        data,_,_=self.request(token,"POST",form=dict(form,code_verifier=secrets.token_urlsafe(48)),headers=auth,expected=(400,))
        require(json.loads(data)["error"]=="invalid_grant","wrong verifier accepted")
        data,_,_=self.request(token,"POST",form=form,headers=auth)
        tokens=json.loads(data)
        require(len(tokens["access_token"]) == 43 and "." not in tokens["access_token"],"expected an opaque upstream UserInfo credential")
        require("refresh_token" not in tokens,"unexpected provider refresh token")
        self.request(ISS+"/userinfo",headers={"Authorization":"Bearer "+tokens["access_token"]})
        self.request(ISS+"/userinfo",headers={"Authorization":"Bearer "+tokens["id_token"]},expected=(401,))
        self.request(token,"POST",form=form,headers=auth,expected=(400,))

def setup(directory):
    subprocess.run(["node",HERE/"fixture.mjs","init",directory],check=True)
    tls=directory/"tls"
    tls.mkdir()
    (directory/"realm.json").chmod(0o444)
    with tempfile.TemporaryDirectory(dir=directory) as ca:
        def openssl(*args):
            subprocess.run(["openssl",*args],cwd=ca,check=True,stderr=subprocess.DEVNULL)
        openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","2","-subj","/CN=P2B root",
                "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign",
                "-addext","subjectKeyIdentifier=hash","-keyout","ca.key","-out",directory/"ca.pem")
        openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=issuer.siwk.test","-keyout",tls/"tls.key","-out","server.csr")
        (Path(ca)/"extensions").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nsubjectAltName=DNS:issuer.siwk.test,DNS:kc.siwk.test\n")
        openssl("x509","-req","-days","2","-set_serial","1","-in","server.csr","-CA",directory/"ca.pem",
                "-CAkey","ca.key","-extfile","extensions","-out",tls/"tls.pem")
    (directory/"ca.pem").chmod(0o444)
    blocks=[]
    for host,upstream,port in [("kc","keycloak",8080),("issuer","issuer",8080)]:
        blocks.append(f"""server {{
          listen 18984 ssl; server_name {host}.siwk.test;
          ssl_certificate /config/tls.pem; ssl_certificate_key /config/tls.key;
          location / {{ proxy_set_header Host $http_host; proxy_set_header X-Forwarded-Proto https;
             proxy_set_header X-Forwarded-Port 18984; proxy_pass http://{upstream}:{port}; }}
        }}""")
    (tls/"nginx.conf").write_text("events {} http {access_log off; "+"\n".join(blocks)+"}")

def configure(directory,compose,env):
    port=subprocess.check_output(compose+["port","issuer","8081"],text=True,env=env).strip().rsplit(":",1)[1]
    def admin(operation,**fields):
        connection=http.client.HTTPConnection("127.0.0.1",int(port),timeout=60)
        try:
            connection.request("POST","/admin/v1/operations",body=json.dumps(dict(operation=operation,**fields)),
                headers={"Authorization":"Bearer "+(directory/"operator-credential").read_text(),"Content-Type":"application/json"})
            result=connection.getresponse()
            require(result.status==200,"provider admin "+operation+" returned "+str(result.status))
            return json.loads(result.read())
        finally:
            connection.close()
    key=admin("publish_key",algorithm="RS256")
    admin("activate_key",kid=key["kid"])
    secret=json.loads((directory/"issuer/peer.json").read_text())["secret"]
    admin("register_service",registration=dict(client_id="keycloak",authorization_code=True,
          redirect_uris=[BROKER],token_endpoint_auth_method="client_secret_basic"),client_secret=secret)

def run(provider=False):
    parent=ROOT/".local"
    parent.mkdir(mode=0o700,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="keycloak-",dir=parent) as tmp:
        directory=Path(tmp)
        setup(directory)
        env=dict(os.environ,STATE=tmp,LOCAL_UID=str(os.getuid()),LOCAL_GID=str(os.getgid()))
        compose=["docker","compose","-p","siwk-"+directory.name,"-f",str(HERE/"compose.yaml")]
        if provider:
            compose.extend(["-f",str(HERE/"provider.yaml")])
            for name,mode in [("db-password",0o444),("operator-credential",0o600)]:
                path=directory/name
                path.write_text(secrets.token_urlsafe(32))
                path.chmod(mode)
        try:
            subprocess.run(compose+["up","--build","-d"],env=env,check=True)
            agent=Agent(directory)
            last_error="no response"
            for _ in range(90):
                try:
                    _,_,code=agent.request(KC+"/realms/proof/.well-known/openid-configuration",expected=(200,404,502,503))
                    if code==200:break
                    last_error=f"HTTP {code}"
                except (OSError,URLError) as exc:
                    last_error=str(exc)
                time.sleep(1)
            else:
                # Before sign-in there are no session credentials in application logs.
                subprocess.run(compose+["logs","--tail","45"],env=env,check=False)
                raise RuntimeError("Keycloak readiness timed out: "+last_error)
            if provider:
                configure(directory,compose,env)
                agent.enroll()
            user=agent.signin("ed25519")
            require(Agent(directory).signin("p256")==user,"different Keycloak accounts")
            if provider:
                counts=subprocess.check_output(compose+["exec","-T","postgres","psql","-XAt","-U","postgres","-d","didlogin",
                    "-c","SELECT count(DISTINCT subject),count(DISTINCT sid) FROM oidc_signins"],text=True,env=env).strip()
                require(counts=="1|2","persistent subject/session evidence differs")
            else:
                evidence=subprocess.check_output(compose+["logs","--no-log-prefix","issuer"],env=env,text=True)
                seen=[line.split() for line in evidence.splitlines() if line.startswith("P2B issued ")]
                require(len(seen)==2 and seen[0][2]==seen[1][2] and seen[0][3]!=seen[1][3],"upstream subject/session evidence differs")
            agent.negative()
            print(("P6A-14" if provider else "P2B-01/02/03")+" passed: two independent signing suites, one Keycloak user, distinct enrollment sessions")
        finally:
            subprocess.run(compose+["down","--volumes","--remove-orphans"],env=env,check=True)

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--provider",action="store_true")
    run(parser.parse_args().provider)
