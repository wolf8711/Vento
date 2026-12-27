"""Disposable host DNS observer. No provider/private data; only public proof host."""
import functools,json,socket,socketserver,struct,sys,threading,time
from pathlib import Path
out=Path(sys.argv[1]);lock=threading.Lock()
def record(**v):
    v["host_time_ns"]=time.time_ns()
    with lock,out.open("a") as f:f.write(json.dumps(v)+"\n")
ALLOWED={"connectivitycheck.gstatic.com","www.gstatic.com","connectivitycheck.android.com","clients3.google.com"}
@functools.lru_cache(maxsize=32)
def lookup(name,q):
    if name not in ALLOWED or q not in (1,28):return []
    af=socket.AF_INET if q==1 else socket.AF_INET6
    try:return list(dict.fromkeys(socket.inet_pton(af,r[4][0]) for r in socket.getaddrinfo(name,443,af,socket.SOCK_STREAM)))[:4]
    except OSError:return []
def answer(data,proto):
    try:
        labels=[];i=12
        while i<len(data):
            size=data[i];i+=1
            if size==0:break
            if size>63 or i+size>len(data):return None
            labels.append(data[i:i+size].decode("ascii").lower());i+=size
        name=".".join(labels);q,klass=struct.unpack("!HH",data[i:i+4]);end=i+4
        addresses=lookup(name,q)
        if name in ALLOWED:record(kind="physical-dns",name=name,qtype=q,proto=proto,answers=[socket.inet_ntop(socket.AF_INET if q==1 else socket.AF_INET6,a) for a in addresses])
        flags=0x8180 if name in ALLOWED else 0x8183
        return data[:2]+struct.pack("!HHHHH",flags,1,len(addresses),0,0)+data[12:end]+b"".join(b"\xc0\x0c"+struct.pack("!HHIH",q,1,1,len(a))+a for a in addresses)
    except Exception:return None
class UDP(socketserver.ThreadingUDPServer):allow_reuse_address=True;daemon_threads=True
class TCP(socketserver.ThreadingTCPServer):allow_reuse_address=True;daemon_threads=True
class U(socketserver.BaseRequestHandler):
    def handle(self):
        data,sock=self.request;r=answer(data,"udp")
        if r:sock.sendto(r,self.client_address)
class T(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        try:
            length=self.request.recv(2)
            if len(length)!=2:return
            n=struct.unpack("!H",length)[0];data=b""
            while len(data)<n:
                chunk=self.request.recv(n-len(data))
                if not chunk:return
                data+=chunk
            r=answer(data,"tcp")
            if r:self.request.sendall(struct.pack("!H",len(r))+r)
        except OSError:pass
udp=UDP(("127.0.0.1",53),U);tcp=TCP(("127.0.0.1",53),T)
threading.Thread(target=udp.serve_forever,daemon=True).start()
threading.Thread(target=tcp.serve_forever,daemon=True).start()
print("DNS_OBSERVER_READY",flush=True);threading.Event().wait()
