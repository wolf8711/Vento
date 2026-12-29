"""Private host-only TLS/proxy fixture. No forwarding outside fixed local ports."""
import json, socket, socketserver, ssl, threading, time, sys, select
from canary_host import start_origins
from canary_relay import associate, backend
from stream_canary import start_streams, BASE_PORT
from pathlib import Path
out, cert, key, canary_events, stream_events = sys.argv[1:]
guard = threading.Lock()
up = {"A": True, "B": True}
def log(**fields):
    with guard, open(out, "a") as f:
        f.write(json.dumps(fields | {"time_ns":time.time_ns()})+"\n")
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
def readn(s,n):
    b=b""
    while len(b)<n:
        x=s.recv(n-len(b))
        if not x: raise EOFError()
        b+=x
    return b
def header(s):
    buf=b""
    while b"\r\n\r\n" not in buf and len(buf)<8192:
        x=s.recv(1)
        if not x: raise EOFError()
        buf+=x
    return buf.split(b"\r\n",1)[0].decode("ascii").split(" ")[1]
def respond(s, code, body=b""):
    s.sendall(f"HTTP/1.1 {code}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()+body)
class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        leaf=self.server.leaf
        log(event="origin-accept",leaf=leaf,peer=list(self.client_address))
        stage="tls-handshake"
        try:
            self.request.settimeout(4)
            with self.server.tls.wrap_socket(self.request,server_side=True) as s:
                log(event="tls-trace",leaf=leaf,peer=list(self.client_address),stage="handshake",version=s.version())
                stage="read-request"
                path=header(s)
                log(event="tls-trace",leaf=leaf,peer=list(self.client_address),stage="request-read",valid=path.startswith("/traffic/"))
                stage="respond"
                if not path.startswith("/traffic/"): return
                nonce=path[9:]
                if not nonce.isalnum(): return
                log(event="tls",leaf=leaf,nonce=nonce,peer=list(self.client_address))
                respond(s,"200 OK",f"{leaf}:{nonce}".encode())
                log(event="tls-trace",leaf=leaf,peer=list(self.client_address),stage="response-sent")
        except (OSError, EOFError, ValueError) as e:
            log(event="tls-trace",leaf=leaf,peer=list(self.client_address),stage=stage,error=type(e).__name__)
class Socks(socketserver.BaseRequestHandler):
    def handle(self):
        s=self.request; leaf=self.server.leaf
        try:
            s.settimeout(5)
            if readn(s,1)!=b"\x05":return
            readn(s,readn(s,1)[0])
            s.sendall(b"\x05\x00")
            request=readn(s,4)
            if request not in (b"\x05\x01\x00\x01",b"\x05\x01\x00\x04",b"\x05\x03\x00\x01",b"\x05\x03\x00\x04"):return
            family=socket.AF_INET6 if request[3]==4 else socket.AF_INET
            host=socket.inet_ntop(family,readn(s,16 if family==socket.AF_INET6 else 4));port=int.from_bytes(readn(s,2),"big")
            if request[1]==3:
                # Pinned sing fdbcdfd4788f ClientHandshake5 encodes a private IPv4
                # destination as IPv6 loopback hint ::1:0. This is a control
                # hint, NOT a forwarding destination. UDP relay remains IPv4
                # loopback-bound and accepts only exact fixture datagrams.
                accepted=host in ("0.0.0.0","::1") and port==0 and up[leaf]
                log(event="udp-associate",leaf=leaf,hint=host,port=port,accepted=accepted)
                if not accepted:
                    s.sendall(b"\x05\x05\x00\x01"+b"\x00"*6);return
                associate(s,leaf,up.get,trace=log);return
            if not ((host=="10.0.2.2" and port in (38090,38091,38101)) or (host=="fec0::2" and port==BASE_PORT)) or not up[leaf]:
                s.sendall(b"\x05\x05\x00\x01"+b"\x00"*6);return
            s.sendall(b"\x05\x00\x00\x01"+b"\x00"*6)
            if port==38090:
                header(s);time.sleep(.18 if leaf=="A" else .015)
                if up[leaf]:
                    log(event="health",leaf=leaf)
                    respond(s,"204 No Content")
                return
            target=("::1", BASE_PORT+(10 if leaf=="A" else 20)) if port==BASE_PORT else (backend(leaf,host,port,False) if port==38101 else ("127.0.0.1",38092 if leaf=="A" else 38093))
            with socket.create_connection(target,timeout=2) as dst:
                log(event="socks",leaf=leaf,peer=list(self.client_address),backend=list(dst.getsockname()))
                if port==BASE_PORT: log(event="ipv6-stream-relay",leaf=leaf,requested=host,port=port,backend=list(dst.getpeername()))
                s.settimeout(None);dst.settimeout(None)
                while True:
                    readable,_,_=select.select([s,dst],[],[],.2 if port==BASE_PORT else 5)
                    if port==BASE_PORT and not readable and up[leaf]:continue
                    if not readable or not up[leaf]:
                        if port==38091:log(event="tls-relay-trace",leaf=leaf,backend=list(dst.getsockname()),stage="idle" if not readable else "peer-down")
                        return
                    for src in readable:
                        data=src.recv(65536)
                        if port==38091:log(event="tls-relay-trace",leaf=leaf,backend=list(dst.getsockname()),stage="read",direction="client" if src is s else "origin",size=len(data))
                        if not data:return
                        (dst if src is s else s).sendall(data)
        except (OSError, EOFError, ValueError): pass
class Control(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(3)
            path=header(self.request)
            if path in ("/A/on","/A/off","/B/on","/B/off"):
                _,leaf,state=path.split("/")
                up[leaf]=state=="on";log(event="control",leaf=leaf,up=up[leaf]);respond(self.request,"200 OK",b"OK")
            else: respond(self.request,"404 Not Found")
        except (OSError, EOFError, ValueError):pass
tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
servers=[]
for port,handler,leaf in [(38091,Origin,"DIRECT"),(38092,Origin,"A"),(38093,Origin,"B"),(38081,Socks,"A"),(38082,Socks,"B"),(38089,Control,"")]:
    srv=S(("127.0.0.1",port),handler);srv.leaf=leaf;srv.tls=tls;servers.append(srv)
    threading.Thread(target=srv.serve_forever,daemon=True).start()
# Separate event stream so the original TLS oracle remains unchanged.
canary_servers=start_origins(canary_events)
stream_servers=start_streams(stream_events)
print("READY",flush=True)
threading.Event().wait()
