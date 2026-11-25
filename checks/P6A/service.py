"""Disposable service for receiving back-channel logout and exercising native client redirects."""
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs,urlsplit,urlencode
import os
import secrets

STATE=Path("/state")
class Peer(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass
    def do_POST(self):
        if self.path!="/logout":
            self.send_error(404)
            return
        form=parse_qs(self.rfile.read(int(self.headers.get("Content-Length","0"))).decode())
        if list(form)!=["logout_token"] or len(form["logout_token"])!=1:
            self.send_error(400)
            return
        failed=(STATE/"down").exists()
        with (STATE/("attempts" if failed else "delivered")).open("a") as handle:
            handle.write(form["logout_token"][0]+"\n")
        self.send_response(503 if failed else 200)
        self.end_headers()
    def do_GET(self):
        target=urlsplit(self.path)
        if target.path=="/start":
            self.send_response(302)
            self.send_header("Set-Cookie","service_session=local-test; Path=/; Secure; HttpOnly")
            self.send_header("Location",os.environ["ISSUER"]+"/authorize?"+target.query)
        elif target.path=="/return" and "service_session=local-test" in self.headers.get("Cookie",""):
            self.send_response(302)
            self.send_header("Location",(STATE/"callback").read_text())
        elif target.path=="/loop":
            self.send_response(302)
            self.send_header("Location","/loop")
        elif target.path=="/html":
            self.send_response(200)
        else:
            self.send_response(400)
        self.end_headers()
ThreadingHTTPServer(("0.0.0.0",8080),Peer).serve_forever()
