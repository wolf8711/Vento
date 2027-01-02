"""Disposable host fixture: fixed VLESS v0 wire headers and authenticated TLS;
the peer never resolves a name or forwards to any external destination."""
import json,re,socket,socketserver,ssl,sys,threading,time
from pathlib import Path
out=Path(sys.argv[1])
DELAY_MS=int(sys.argv[4])
assert DELAY_MS in (250,1500)
WIRE=sys.argv[5]
assert WIRE in ("baseline","nodelay")
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[2],sys.argv[3])
lock=threading.Lock()
def log(**fields):
    fields["wall_ns"]=time.time_ns();fields["mono_ns"]=time.monotonic_ns()
    with lock, out.open("a") as f:
        f.write(json.dumps(fields,sort_keys=True)+"\n")
        f.flush()
def readn(sock,n):
    buf=b""
    while len(buf)<n:
        part=sock.recv(n-len(buf))
        if not part:raise EOFError()
        buf+=part
    return buf
def serve_tls(raw,label,port,on_payload=None):
    with ctx.wrap_socket(raw,server_side=True) as tls:
        buf=b""
        while b"\r\n\r\n" not in buf and len(buf)<8192:
            chunk=tls.recv(1024)
            if not chunk:return
            buf+=chunk
        m=re.fullmatch(rb"GET /scope/([0-9a-f]{32}) HTTP/1\.1\r\nHost: 10\.0\.2\.2\r\nConnection: close\r\n\r\n",buf)
        if not m:
            log(kind="bad_request",leaf=label,port=port);return
        nonce=m.group(1).decode("ascii");body=(label+":"+nonce).encode("ascii")
        if on_payload is not None:on_payload()
        log(kind="tls_payload",leaf=label,port=port,nonce=nonce)
        tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: "+str(len(body)).encode()+b"\r\nConnection: close\r\n\r\n"+body)
        # Send close_notify. A waiting client reads clean EOF.
        try:
            tls.unwrap().close()
        except (OSError,ValueError):
            pass
def serve_health(raw,label):
    buf=b""
    while b"\r\n\r\n" not in buf and len(buf)<8192:
        chunk=raw.recv(1024)
        if not chunk:return
        buf+=chunk
    lines=buf.split(b"\r\n")
    if lines[0]!=b"HEAD /health HTTP/1.1" or b"Host: 127.0.0.1:38092" not in lines:
        log(kind="bad_request",leaf=label,port=38092);return
    start=time.monotonic_ns()
    if label=="B":time.sleep(DELAY_MS/1000)
    duration=(time.monotonic_ns()-start)//1_000_000
    log(kind="health_header",leaf=label,port=38092,duration_ms=duration,configured_delay_ms=DELAY_MS if label=="B" else 0)
    raw.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
    log(kind="health_sent",leaf=label,port=38092)
class Vless(socketserver.BaseRequestHandler):
    def handle(self):
        leaf=self.server.leaf;s=self.request;s.settimeout(4)
        if WIRE=="nodelay":s.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        log(kind="vless_accept",leaf=leaf)
        try:
            h=readn(s,26)
            if (h[0]!=0 or h[1:17]!=bytes.fromhex("d0ccef2907a14f4a9c95df2bbd6440c1") or
                h[17]!=0 or h[18]!=1 or h[21]!=1):
                log(kind="bad_header",leaf=leaf);return
            host=socket.inet_ntoa(h[22:26]);port=int.from_bytes(h[19:21],"big")
            if not ((host=="10.0.2.2" and port in (38090,38091)) or (host=="127.0.0.1" and port==38092)):
                log(kind="wrong_destination",leaf=leaf,port=port);return
            log(kind="vless_request",leaf=leaf,port=port)
            s.sendall(b"\x00\x00")
            if port==38092:
                serve_health(s,leaf);return
            def close_a():
                if leaf=="A":
                    # Closing the listening peer before releasing the proven
                    # TLS payload guarantees real failure on the next health dial.
                    self.server.shutdown()
                    self.server.server_close()
                    log(kind="peer_retired",leaf="A")
            serve_tls(s,leaf,port,close_a)
        except (OSError,EOFError,ValueError) as e:
            log(kind="vless_end",leaf=leaf,error=type(e).__name__)
class Direct(socketserver.BaseRequestHandler):
    def handle(self):
        port=self.server.server_address[1]
        log(kind="direct_accept",leaf="DIRECT",port=port)
        self.request.settimeout(3)
        try:serve_tls(self.request,"DIRECT",port)
        except (OSError,EOFError,ValueError):pass
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
servers=[]
for port,handler,leaf in [(38081,Vless,"A"),(38082,Vless,"B"),(38083,Vless,"C"),(38090,Direct,"DIRECT"),(38091,Direct,"DIRECT")]:
    server=Server(("127.0.0.1",port),handler);server.leaf=leaf;servers.append(server)
for server in servers:
    threading.Thread(target=server.serve_forever,daemon=True).start()
print("READY",flush=True)
while True:time.sleep(1)
