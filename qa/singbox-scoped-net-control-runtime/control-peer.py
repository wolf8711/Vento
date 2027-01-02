"""Isolated Android emulator transport control -- no forwarding or DNS."""
import json,re,socket,socketserver,sys,threading,time
from pathlib import Path
out=Path(sys.argv[1])
lock=threading.Lock()
HEAD=b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
def log(**fields):
    fields["wall_ns"]=time.time_ns();fields["mono_ns"]=time.monotonic_ns()
    with lock,out.open("a") as f:f.write(json.dumps(fields,sort_keys=True)+"\n")
class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        leaf=self.server.leaf;s=self.request;s.settimeout(4)
        buf=b""
        try:
            while b"\r\n\r\n" not in buf and len(buf)<512:
                part=s.recv(512)
                if not part:raise EOFError()
                buf+=part
            m=re.fullmatch(rb"HEAD /control/([0-9a-f]{32})/(split|joined|split_nd|joined_nd) HTTP/1\.1\r\nHost: 10\.0\.2\.2\r\nConnection: close\r\n\r\n",buf)
            if not m:
                log(kind="bad_request",leaf=leaf);return
            nonce,pattern=(x.decode("ascii") for x in m.groups())
            s.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,int(pattern.endswith("_nd")))
            log(kind="request",leaf=leaf,nonce=nonce,pattern=pattern)
            if pattern.startswith("split"):
                s.sendall(b"\x00\x00")
                log(kind="prefix_sent",leaf=leaf,nonce=nonce,pattern=pattern)
            before=time.monotonic_ns()
            if leaf=="B":time.sleep(.25)
            elapsed=(time.monotonic_ns()-before)//1_000_000
            log(kind="header_send",leaf=leaf,nonce=nonce,pattern=pattern,duration_ms=elapsed)
            s.sendall(HEAD if pattern.startswith("split") else b"\x00\x00"+HEAD)
            log(kind="header_sent",leaf=leaf,nonce=nonce,pattern=pattern)
        except (OSError,ValueError,EOFError) as e:
            log(kind="error",leaf=leaf,error=type(e).__name__)
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
servers=[]
for port,leaf in [(38101,"A"),(38102,"B")]:
    server=Server(("127.0.0.1",port),Handler);server.leaf=leaf;servers.append(server)
for server in servers:threading.Thread(target=server.serve_forever,daemon=True).start()
print("READY",flush=True)
while True:time.sleep(1)
