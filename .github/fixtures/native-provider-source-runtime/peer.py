"""Controlled CI-only SOCKS/TLS peer. No external forwarding or DNS."""
import json, socket, socketserver, ssl, threading, select, sys, time
from pathlib import Path
out, cert, key = sys.argv[1:]
lock = threading.Lock()
# First payload through A changes only the controlled peer availability.
# Existing accepted relay stays alive until its own EOF; no replay.
failover = threading.Event()
launch_holds = set()
dual = {}
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(cert,key)
def log(**fields):
    with lock, open(out,"a") as f: f.write(json.dumps(fields)+"\n")
def readn(s,n):
    b=b""
    while len(b)<n:
        x=s.recv(n-len(b))
        if not x: raise EOFError()
        b+=x
    return b
def path(s):
    b=b""
    while b"\r\n\r\n" not in b and len(b)<8192:b+=readn(s,1)
    return b.split(b"\r\n",1)[0].decode("ascii").split(" ")[1]
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(4)
            with tls.wrap_socket(self.request,server_side=True) as s:
                p=path(s)
                if self.server.leaf=="REFRESH":
                    if p.startswith("/refresh-dual/"):
                        import uuid
                        nonce=str(uuid.UUID(p.rsplit("/",1)[1]))
                        if p!="/refresh-dual/"+nonce:return
                        with lock:
                            state=dual.setdefault(nonce,{"requests":0,"auto":False,"manual":False,"retired":False,"release":threading.Event()})
                            state["requests"]+=1
                            sequence=state["requests"]
                        if sequence==1:
                            s.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 32768\r\nConnection: close\r\n\r\nX")
                            start=time.monotonic()
                            log(kind="dual_auto_prefix",nonce=nonce)
                            with lock:state["auto"]=True
                            closed=False
                            try:
                                s.settimeout(15)
                                closed=not s.recv(1)
                            except (ssl.SSLEOFError,ConnectionResetError):
                                closed=True
                            except OSError:pass
                            log(kind="dual_auto_closed" if closed else "dual_auto_failed",nonce=nonce,ms=round(1000*(time.monotonic()-start)))
                            with lock:state["retired"]=closed
                            return
                        if sequence!=2:
                            log(kind="dual_unexpected_request",nonce=nonce)
                            return
                        a=uuid.uuid5(uuid.UUID(nonce),"manual-a")
                        b=uuid.uuid5(uuid.UUID(nonce),"manual-b")
                        body=(f"vless://{a}@192.0.2.10:443?security=tls&type=tcp#Manual%20A\n"
                              f"vless://{b}@192.0.2.11:443?security=tls&type=tcp#Manual%20B\n").encode()
                        s.sendall((f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
                                   "profile-title: Manual provider\r\nsubscription-userinfo: upload=3; download=4; total=100\r\n"
                                   "Connection: close\r\n\r\n").encode()+body[:1])
                        log(kind="dual_manual_prefix",nonce=nonce)
                        with lock:state["manual"]=True
                        if not state["release"].wait(12):
                            log(kind="dual_manual_release_timeout",nonce=nonce)
                            return
                        try:
                            s.sendall(body[1:])
                            log(kind="dual_manual_success",nonce=nonce,bytes=len(body))
                        except OSError:
                            log(kind="dual_manual_failed",nonce=nonce)
                        return
                    if p.startswith("/refresh-dual-control/"):
                        import uuid
                        _,_,stage,raw=p.split("/") if p.count("/")==3 else ("","","","")
                        nonce=str(uuid.UUID(raw))
                        if p!="/refresh-dual-control/"+stage+"/"+nonce:return
                        with lock:
                            state=dual.get(nonce)
                            if stage=="auto":ready=state is not None and state["auto"]
                            elif stage=="both":ready=state is not None and state["auto"] and state["manual"] and not state["retired"]
                            elif stage=="retired":ready=state is not None and state["retired"] and state["manual"]
                            elif stage=="release":
                                ready=state is not None and state["retired"] and state["manual"] and not state["release"].is_set()
                                if ready:state["release"].set()
                            else:ready=False
                        status="204 No Content" if ready else "404 Not Found"
                        s.sendall(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
                        return
                    if p.startswith("/refresh-success/"):
                        import uuid
                        nonce=str(uuid.UUID(p.rsplit("/",1)[1]))
                        if p!="/refresh-success/"+nonce:return
                        # Two independent credentials; no provider/network contact.
                        a=uuid.uuid5(uuid.UUID(nonce),"launch-a")
                        b=uuid.uuid5(uuid.UUID(nonce),"launch-b")
                        body=(f"vless://{a}@192.0.2.10:443?security=tls&type=tcp#Launch%20A\n"
                              f"vless://{b}@192.0.2.11:443?security=tls&type=tcp#Launch%20B\n").encode()
                        s.sendall((f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
                                   "profile-title: Launch provider\r\nsubscription-userinfo: upload=3; download=4; total=100\r\n"
                                   "Connection: close\r\n\r\n").encode()+body)
                        log(kind="launch_success",nonce=nonce,bytes=len(body))
                        return
                    if p.startswith(("/refresh-hold/","/refresh-ready/")):
                        import uuid
                        nonce=str(uuid.UUID(p.rsplit("/",1)[1]))
                        if p=="/refresh-ready/"+nonce:
                            with lock:
                                ready=nonce in launch_holds
                            status="204 No Content" if ready else "404 Not Found"
                            if ready:log(kind="launch_hold_ready",nonce=nonce)
                            s.sendall(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
                            return
                        if p!="/refresh-hold/"+nonce:return
                        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 32768\r\nConnection: close\r\n\r\nX")
                        start=time.monotonic()
                        log(kind="launch_hold_prefix",nonce=nonce)
                        with lock:
                            launch_holds.add(nonce)
                        try:
                            s.settimeout(15)
                            data=s.recv(1)
                            if data:log(kind="launch_hold_unexpected_data",nonce=nonce)
                            else:log(kind="launch_hold_closed",nonce=nonce,ms=round(1000*(time.monotonic()-start)))
                        except (ssl.SSLEOFError,ConnectionResetError):
                            log(kind="launch_hold_closed",nonce=nonce,ms=round(1000*(time.monotonic()-start)))
                        except OSError:
                            log(kind="launch_hold_close_failed",nonce=nonce)
                        finally:
                            with lock:
                                launch_holds.discard(nonce)
                        return
                    if p.startswith("/refresh-launch/"):
                        log(kind="launch_forbidden_request")
                        return
                    if not p.startswith("/refresh-cancel/") or len(p)!=48 or not p[16:].isalnum():return
                    nonce=p[16:]
                    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 32768\r\nConnection: close\r\n\r\nX")
                    log(kind="refresh_prefix",nonce=nonce)
                    start=time.monotonic()
                    s.settimeout(15)
                    try:
                        data=s.recv(1)
                        if data:log(kind="refresh_unexpected_data",nonce=nonce)
                        else:log(kind="refresh_closed",nonce=nonce,ms=round(1000*(time.monotonic()-start)))
                    except (ssl.SSLEOFError,ConnectionResetError):
                        log(kind="refresh_closed",nonce=nonce,ms=round(1000*(time.monotonic()-start)))
                    except OSError:
                        log(kind="refresh_close_failed",nonce=nonce)
                elif p=="/health":
                    log(kind="health",leaf=self.server.leaf)
                    s.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                elif p.startswith("/traffic/") and len(p)==41 and p[9:].isalnum():
                    nonce=p[9:];body=f"{self.server.leaf}:{nonce}".encode()
                    log(kind="payload",leaf=self.server.leaf,nonce=nonce)
                    s.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()+body)
                    if self.server.leaf=="A" and not failover.is_set():
                        failover.set(); log(kind="peer_switch", before="A", after="B")
        except (OSError, EOFError, ValueError):pass
class Socks(socketserver.BaseRequestHandler):
    def handle(self):
        s=self.request
        try:
            s.settimeout(5)
            if readn(s,1)!=b"\x05":return
            methods=readn(s,readn(s,1)[0])
            if 0 not in methods:return
            s.sendall(b"\x05\x00")
            req=readn(s,4)
            if req!=b"\x05\x01\x00\x01":return
            host=socket.inet_ntoa(readn(s,4));port=int.from_bytes(readn(s,2),"big")
            if host!="10.0.2.2" or port not in (38090,38091):
                s.sendall(b"\x05\x05\x00\x01"+b"\x00"*6);return
            if (self.server.leaf=="A") == failover.is_set():
                log(kind="unavailable",leaf=self.server.leaf,port=port)
                s.sendall(b"\x05\x05\x00\x01"+b"\x00"*6);return
            origin=38092 if self.server.leaf=="A" else 38093
            with socket.create_connection(("127.0.0.1",origin),timeout=2) as dst:
                s.sendall(b"\x05\x00\x00\x01"+b"\x00"*6)
                s.settimeout(None);dst.settimeout(None)
                log(kind="socks",leaf=self.server.leaf,port=port)
                while True:
                    readable,_,_=select.select([s,dst],[],[],8)
                    if not readable:return
                    for src in readable:
                        data=src.recv(65536)
                        if not data:return
                        (dst if src is s else s).sendall(data)
        except (OSError,EOFError,ValueError):pass
servers=[]
for port,handler,leaf in [(38090,Origin,"DIRECT"),(38091,Origin,"DIRECT"),(38092,Origin,"A"),(38093,Origin,"B"),(38094,Origin,"REFRESH"),(38081,Socks,"A"),(38082,Socks,"B")]:
    s=Server(("127.0.0.1",port),handler);s.leaf=leaf;servers.append(s)
    threading.Thread(target=s.serve_forever,daemon=True).start()
print("READY",flush=True)
threading.Event().wait()


