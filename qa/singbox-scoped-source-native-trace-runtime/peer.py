"""Fixed loopback SOCKS5 fixture; never resolves or forwards any external target."""
import json,re,socket,socketserver,ssl,sys,threading,time
from pathlib import Path
out=Path(sys.argv[1])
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
def serve_tls(raw,label):
    with ctx.wrap_socket(raw,server_side=True) as tls:
        buf=b""
        while b"\r\n\r\n" not in buf and len(buf)<8192:
            chunk=tls.recv(1024)
            if not chunk:return
            buf+=chunk
        lines=buf.split(b"\r\n")
        if lines[0]==b"HEAD /health HTTP/1.1" and b"Host: 10.0.2.2:38090" in lines:
            if label=="A":time.sleep(.2)
            log(kind="health",leaf=label)
            tls.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            log(kind="health_sent",leaf=label)
        else:
            m=re.fullmatch(rb"GET /(scope|held)/([0-9a-f]{32}) HTTP/1\.1\r\nHost: 10\.0\.2\.2\r\nConnection: close\r\n\r\n",buf)
            if not m:
                log(kind="bad_request",leaf=label);return
            kind=m.group(1).decode("ascii");nonce=m.group(2).decode("ascii");body=(label+":"+nonce).encode("ascii")
            if kind=="scope":
                log(kind="tls_payload",leaf=label,nonce=nonce)
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: "+str(len(body)).encode()+b"\r\nConnection: close\r\n\r\n"+body)
            else:
                log(kind="held_prefix",leaf=label,nonce=nonce)
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 32768\r\nConnection: close\r\n\r\n"+body)
                begin=time.monotonic()
                tls.settimeout(12)
                try:
                    data=tls.recv(1)
                    if data:log(kind="held_unexpected_data",leaf=label,nonce=nonce);return
                except (ssl.SSLEOFError,ConnectionResetError):
                    pass
                except OSError:
                    log(kind="held_close_failed",leaf=label,nonce=nonce);return
                log(kind="held_closed",leaf=label,nonce=nonce,ms=round(1000*(time.monotonic()-begin)))
                return
        try:tls.unwrap().close()
        except (OSError,ValueError):pass
class Socks(socketserver.BaseRequestHandler):
    def handle(self):
        leaf=self.server.leaf;s=self.request;s.settimeout(5)
        log(kind="socks_accept",leaf=leaf)
        try:
            if readn(s,1)!=b"\x05":log(kind="bad_header",leaf=leaf);return
            methods=readn(s,readn(s,1)[0])
            if 0 not in methods:log(kind="bad_header",leaf=leaf);return
            s.sendall(b"\x05\x00")
            h=readn(s,4)
            if h!=b"\x05\x01\x00\x01":
                # Generated source includes DNS config; scoped source must
                # never send a local application packet outside this fixture.
                log(kind="denied_destination",leaf=leaf,header=h.hex())
                s.sendall(b"\x05\x05\x00\x01"+b"\x00"*6);return
            host=socket.inet_ntoa(readn(s,4));port=int.from_bytes(readn(s,2),"big")
            if (host,port)!=("10.0.2.2",38090):
                log(kind="denied_destination",leaf=leaf,port=port)
                s.sendall(b"\x05\x05\x00\x01"+b"\x00"*6);return
            log(kind="socks_request",leaf=leaf,port=port)
            s.sendall(b"\x05\x00\x00\x01"+b"\x00"*6)
            serve_tls(s,leaf)
        except (OSError,EOFError,ValueError) as e:
            log(kind="socks_end",leaf=leaf,error=type(e).__name__)
class Direct(socketserver.BaseRequestHandler):
    def handle(self):
        log(kind="direct_accept",leaf="DIRECT",port=self.server.server_address[1])
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
servers=[]
for port,handler,leaf in [(38081,Socks,"A"),(38082,Socks,"B"),(38090,Direct,"DIRECT")]:
    server=Server(("127.0.0.1",port),handler);server.leaf=leaf;servers.append(server)
for server in servers:
    threading.Thread(target=server.serve_forever,daemon=True).start()
print("READY",flush=True)
while True:time.sleep(1)
