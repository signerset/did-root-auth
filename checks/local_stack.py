"""Isolated provider projects shared by HTTP acceptance runners."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import shlex
import socket
import subprocess
import time
from urllib.request import urlopen

ROOT=Path(__file__).resolve().parents[1]

def ports():
    with ExitStack() as stack:
        pair=[stack.enter_context(socket.socket()) for _ in range(3)]
        for sock in pair:
            sock.bind(("127.0.0.1",0))
        return [sock.getsockname()[1] for sock in pair]

class Instance:
    def __init__(self,standalone=False):
        self.name="ci-"+secrets.token_hex(7)
        self.port,self.peer,self.admin=ports()
        self.standalone=standalone
        self.issuer="https://"+self.name+".siwk.test"
        self.state=ROOT/".local"/("provider-"+self.name)
        self.state.mkdir(mode=0o700,parents=True)
        self.env=dict(os.environ,SIWK_STACK_INSTANCE=self.name,SIWK_STACK_PORT=str(self.port),
                      SIWK_STACK_PEER_PORT=str(self.peer),SIWK_STACK_ADMIN_PORT=str(self.admin),BASE_URL=self.issuer+"/provider")
        self.project="didroot-local-"+self.name
    def stack(self,action,**options):
        args=["deploy/local/stack",action]
        if self.standalone:args.append("--standalone")
        return subprocess.run(args,env=self.env,check=True,**options)
    def up(self,modes,rate=100):
        self.env.update(SIGNUP_MODES=modes,RATE_LIMIT=str(rate))
        self.stack("up")
    def restart(self):
        self.stack("restart-provider")
        for _ in range(40):
            try:
                with urlopen(f"http://127.0.0.1:{self.port}/ready",timeout=1) as r:
                    if r.status==200:return
            except OSError:
                pass
            time.sleep(.25)
        raise RuntimeError("provider never returned ready")
    def probe(self,file,scenario,dir):
        subprocess.run(["node",file,scenario,dir,str(self.port),str(self.peer),self.issuer],check=True)
    def sql(self,statement,params=None):
        args=["docker","exec","-i",self.project+"-postgres-1","psql","-X","--quiet","-tA","-v","ON_ERROR_STOP=1","-U","postgres","-d","didlogin"]
        for name,value in (params or {}).items():args.extend(["-v",name+"="+value])
        return subprocess.check_output(args,input=statement,text=True).strip()
    def verify_credentials(self):
        secret=(self.state/"peer-credential").read_text()
        for svc in ["postgres","service-peer","did-login"]:
            name=self.project+"-"+svc+"-1"
            details=json.loads(subprocess.check_output(["docker","inspect",name]))[0]
            mounts=[Path(m["Source"].removeprefix("/host_mnt")) for m in details["Mounts"] if m["Type"]=="bind"]
            private=self.state/"peer-credential"
            assert any(private.is_relative_to(source) for source in mounts)==(svc=="did-login")
            assert any(m["Destination"]=="/run/peer-credential" for m in details["Mounts"])==(svc=="did-login")
            assert secret not in json.dumps(details)
            logs=subprocess.check_output(["docker","logs",name],stderr=subprocess.STDOUT)
            assert secret.encode() not in logs
