#!/usr/bin/env python3
"""Two isolated local TCP peers; exact nonce and route readback, no external egress."""
import json,re,socketserver,sys,threading,signal
from pathlib import Path
out=Path(sys.argv[1])
lock=threading.Lock()
class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        nonce=self.rfile.readline(65).strip()
        if not re.fullmatch(rb"[0-9a-f]{32}",nonce): return
        token=nonce.decode("ascii")
        route=self.server.route
        with lock:
            with out.open("a",encoding="utf-8") as log:
                log.write(json.dumps({"token":token,"route":route})+"\n")
        self.wfile.write((route+":"+token+"\n").encode("ascii"))
        self.wfile.flush()
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
servers=[]
for port,route in ((39130,"direct"),(39131,"proxy")):
    srv=Server(("127.0.0.1",port),Handler);srv.route=route;servers.append(srv)
    threading.Thread(target=srv.serve_forever,daemon=True).start()
print("SPLIT_PEERS_READY",flush=True)
signal.pause()
