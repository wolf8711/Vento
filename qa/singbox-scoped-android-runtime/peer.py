"""Disposable host fixture: fixed SOCKS handshakes and authenticated TLS;
the peer never resolves a name or forwards to any external destination."""
import json,re,socket,socketserver,ssl,sys,threading,time
from pathlib import Path
out=Path(sys.argv[1])
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[2],sys.argv[3])
lock=threading.Lock()
def log(**fields):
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
def serve_tls(raw,label,port):
    with ctx.wrap_socket(raw,server_side=True) as tls:
        buf=b""
        while b"\r\n\r\n" not in buf and len(buf)<8192:
            chunk=tls.recv(1024)
            if not chunk:return
            buf+=chunk
        m=re.fullmatch(rb"GET /(scope|hold)/([0-9a-f]{32}) HTTP/1\.1\r\nHost: 10\.0\.2\.2\r\nConnection: close\r\n\r\n",buf)
        if not m:
            log(kind="bad_request",leaf=label,port=port);return
        nonce=m.group(2).decode("ascii")
        if m.group(1)==b"hold":
            tls.settimeout(40)
            body=("H:"+nonce).encode("ascii")
            log(kind="held_payload",leaf=label,port=port,nonce=nonce)
            started=time.monotonic()
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n"+body)
            try:
                observed=tls.recv(1)
                result="eof" if not observed else "unexpected_data"
            except socket.timeout:result="timeout"
            except (ConnectionResetError,BrokenPipeError,ssl.SSLEOFError):result="reset"
            log(kind="held_close",leaf=label,port=port,nonce=nonce,result=result,ms=round(1000*(time.monotonic()-started)))
            return
        body=(label+":"+nonce).encode("ascii")
        log(kind="tls_payload",leaf=label,port=port,nonce=nonce)
        tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: "+str(len(body)).encode()+b"\r\nConnection: close\r\n\r\n"+body)
        # Send close_notify. A waiting client reads clean EOF.
        try:
            tls.unwrap().close()
        except (OSError,ValueError):
            pass
class Socks(socketserver.BaseRequestHandler):
    def handle(self):
        leaf=self.server.leaf;s=self.request;s.settimeout(4)
        log(kind="socks_accept",leaf=leaf)
        try:
            if readn(s,1)!=b"\x05":return
            methods=readn(s,readn(s,1)[0])
            if 0 not in methods:return
            s.sendall(b"\x05\x00")
            if readn(s,4)!=b"\x05\x01\x00\x01":return
            host=socket.inet_ntoa(readn(s,4));port=int.from_bytes(readn(s,2),"big")
            if host!="10.0.2.2" or port not in (38090,38091):
                log(kind="wrong_destination",leaf=leaf,port=port)
                s.sendall(b"\x05\x05\x00\x01"+b"\x00"*6);return
            log(kind="socks_request",leaf=leaf,port=port)
            s.sendall(b"\x05\x00\x00\x01"+b"\x00"*6)
            serve_tls(s,leaf,port)
        except (OSError,EOFError,ValueError) as e:
            log(kind="socks_end",leaf=leaf,error=type(e).__name__)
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
for port,handler,leaf in [(38081,Socks,"A"),(38082,Socks,"B"),(38090,Direct,"DIRECT"),(38091,Direct,"DIRECT")]:
    server=Server(("127.0.0.1",port),handler);server.leaf=leaf;servers.append(server)
for server in servers:
    threading.Thread(target=server.serve_forever,daemon=True).start()
print("READY",flush=True)
while True:time.sleep(1)
