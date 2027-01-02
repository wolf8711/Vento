"""Fixed emulator-only independent TLS Trojan peer, nested authenticated TLS.
No external forwarding or DNS. The direct/denied sinks record any attempt."""
import hashlib,json,re,socket,socketserver,ssl,sys,threading,time
from pathlib import Path
out=Path(sys.argv[1])
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version=ssl.TLSVersion.TLSv1_2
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
def payload(buf,label,port):
    m=re.fullmatch(rb"GET /scope/([0-9a-f]{32}) HTTP/1\.1\r\nHost: 10\.0\.2\.2\r\nConnection: close\r\n\r\n",buf)
    if not m:
        log(kind="bad_request",leaf=label,port=port);raise ValueError("invalid fixture request")
    nonce=m.group(1).decode("ascii");body=(label+":"+nonce).encode("ascii")
    log(kind="tls_payload",leaf=label,port=port,nonce=nonce)
    return b"HTTP/1.1 200 OK\r\nContent-Length: "+str(len(body)).encode()+b"\r\nConnection: close\r\n\r\n"+body
def serve_nested(outer,label,port):
    incoming,outgoing=ssl.MemoryBIO(),ssl.MemoryBIO()
    tls=ctx.wrap_bio(incoming,outgoing,server_side=True)
    def flush():
        while outgoing.pending:
            outer.sendall(outgoing.read())
    def operation(fn):
        while True:
            try:
                result=fn();flush();return result
            except ssl.SSLWantReadError:
                flush();chunk=outer.recv(16384)
                if not chunk:incoming.write_eof();raise EOFError()
                incoming.write(chunk)
            except ssl.SSLWantWriteError:
                flush()
    operation(tls.do_handshake)
    buf=b""
    while b"\r\n\r\n" not in buf and len(buf)<8192:
        chunk=operation(lambda:tls.read(1024))
        if not chunk:return
        buf+=chunk
    held=re.fullmatch(rb"GET /hold/([0-9a-f]{32}) HTTP/1\.1\r\nHost: 10\.0\.2\.2\r\nConnection: close\r\n\r\n",buf)
    if held:
        nonce=held.group(1).decode("ascii")
        outer.settimeout(40)
        body=("H:"+nonce).encode("ascii")
        response=b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n"+body
        log(kind="held_payload",leaf=label,port=port,nonce=nonce)
        started=time.monotonic()
        assert operation(lambda:tls.write(response))==len(response)
        try:
            observed=outer.recv(1)
            result="eof" if not observed else "unexpected_data"
        except socket.timeout:result="timeout"
        except (ConnectionResetError,BrokenPipeError,ssl.SSLEOFError):result="reset"
        log(kind="held_close",leaf=label,port=port,nonce=nonce,result=result,ms=round(1000*(time.monotonic()-started)))
        return
    response=payload(buf,label,port)
    assert operation(lambda:tls.write(response))==len(response)
    try:operation(tls.unwrap)
    except (OSError,ValueError,EOFError):pass
class Trojan(socketserver.BaseRequestHandler):
    def handle(self):
        leaf=self.server.leaf;s=self.request;s.settimeout(4)
        log(kind="trojan_accept",leaf=leaf)
        try:
            with ctx.wrap_socket(s,server_side=True) as outer:
                log(kind="outer_tls",leaf=leaf)
                h=readn(outer,68)
                if (h[:56]!=hashlib.sha224(b"vento-fixture-only-trojan").hexdigest().encode() or
                    h[56:58]!=b"\r\n" or h[58:60]!=b"\x01\x01" or h[66:68]!=b"\r\n"):
                    log(kind="bad_header",leaf=leaf);return
                host=socket.inet_ntoa(h[60:64]);port=int.from_bytes(h[64:66],"big")
                if host!="10.0.2.2" or port not in (38090,38091):
                    log(kind="wrong_destination",leaf=leaf,port=port);return
                log(kind="trojan_request",leaf=leaf,port=port)
                serve_nested(outer,leaf,port)
        except (OSError,EOFError,ValueError) as e:
            log(kind="trojan_end",leaf=leaf,error=type(e).__name__)
class Direct(socketserver.BaseRequestHandler):
    def handle(self):
        port=self.server.server_address[1]
        log(kind="direct_accept",leaf="DIRECT",port=port)
        self.request.settimeout(3)
        try:
            with ctx.wrap_socket(self.request,server_side=True) as tls:
                buf=b""
                while b"\r\n\r\n" not in buf and len(buf)<8192:
                    chunk=tls.recv(1024)
                    if not chunk:return
                    buf+=chunk
                tls.sendall(payload(buf,"DIRECT",port))
        except (OSError,EOFError,ValueError):pass
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
servers=[]
for port,handler,leaf in [(38081,Trojan,"A"),(38082,Trojan,"B"),(38090,Direct,"DIRECT"),(38091,Direct,"DIRECT")]:
    server=Server(("127.0.0.1",port),handler);server.leaf=leaf;servers.append(server)
for server in servers:
    threading.Thread(target=server.serve_forever,daemon=True).start()
print("READY",flush=True)
while True:time.sleep(1)
