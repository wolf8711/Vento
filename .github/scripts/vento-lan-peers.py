#!/usr/bin/env python3
"""Disposable loopback-only peers. Marker traffic stays local; explicit public HTTPS SNI allowlist only is forwarded. No TLS termination, open proxy or provider credentials."""
import argparse, json, socket, socketserver, struct, threading, time, select, sys, ipaddress, functools
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("--out",required=True)
args=p.parse_args()
out=Path(args.out)
out.parent.mkdir(parents=True,exist_ok=True)
lock=threading.Lock()
example_count=0
def record(**v):
    v["host_time_ns"]=time.time_ns()
    with lock, out.open("a",encoding="utf-8") as f:
        f.write(json.dumps(v,ensure_ascii=True)+"\n")
        f.flush()
def name_dns(data):
    try:
        labels=[]; i=12
        while i<len(data):
            n=data[i];i+=1
            if n==0:break
            if n>63 or i+n>len(data):return None,None
            labels.append(data[i:i+n].decode("ascii").lower());i+=n
        if not labels or i+4>len(data):return None,None
        return ".".join(labels),i+4
    except Exception:return None,None
PUBLIC_HOSTS={"example.com","www.cloudflare.com","www.google.com","www.gstatic.com","cloudflare-dns.com","one.one.one.one","connectivitycheck.gstatic.com","connectivitycheck.android.com","clients3.google.com"}
@functools.lru_cache(maxsize=64)
def lookup(name,qtype):
    if name not in PUBLIC_HOSTS:return []
    af=socket.AF_INET if qtype==1 else socket.AF_INET6 if qtype==28 else None
    if af is None:return []
    try:return list(dict.fromkeys(socket.inet_pton(af,r[4][0]) for r in socket.getaddrinfo(name,443,af,socket.SOCK_STREAM)))[:4]
    except OSError:return []
def public_dns(data,name,end):
    qtype=struct.unpack("!H",data[end-4:end-2])[0]
    answers=lookup(name,qtype)
    flags=0x8180 if answers or name in PUBLIC_HOSTS else 0x8183
    return data[:2]+struct.pack("!HHHHH",flags,1,len(answers),0,0)+data[12:end]+b"".join(
        b"\xc0\x0c"+struct.pack("!HHIH",qtype,1,30,len(a))+a for a in answers)
def reply(data,path,port,kind,family=None,dst=None):
    if data.startswith(b"VLEAK|"):
        mark=data.decode("ascii","replace").strip()
        record(path=path,kind=kind,port=port,family=family,dst=dst,marker=mark)
        return ("DIRECT\n" if path=="direct" else "PROXY\n").encode()
    name,end=name_dns(data)
    if name and end and name.startswith("vlk-"):
        record(path=path,kind="dns",port=port,family=family,dst=dst,marker=name)
        return data[:2]+b"\x81\x83\x00\x01\x00\x00\x00\x00\x00\x00"+data[12:end]
    # Real public resolution only for explicit test/Android validation domains.
    if name and end and port==53:
        if name in PUBLIC_HOSTS:record(path=path,kind="public-dns",name=name,port=port,family=family)
        return public_dns(data,name,end)
    return None

class TCP(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
class UDP(socketserver.ThreadingUDPServer):
    allow_reuse_address=True
    daemon_threads=True
class TCP6(TCP):address_family=socket.AF_INET6
class UDP6(UDP):address_family=socket.AF_INET6

class PhysicalTCP(socketserver.BaseRequestHandler):
    def handle(self):
        port=self.server.server_address[1]
        family=6 if self.server.address_family==socket.AF_INET6 else 4
        if port!=53:record(path="direct",kind="tcp-accept",port=port,family=family)
        try:
            self.request.settimeout(0.7)
            data=self.request.recv(2048)
            if port==53 and len(data)>2:
                ans=reply(data[2:],"direct",port,"tcp",family)
                if ans:self.request.sendall(struct.pack("!H",len(ans))+ans)
            else:
                ans=reply(data,"direct",port,"tcp",family)
                if ans:self.request.sendall(ans)
        except (OSError,ValueError):pass

class PhysicalUDP(socketserver.BaseRequestHandler):
    def handle(self):
        data,sock=self.request
        port=self.server.server_address[1]
        family=6 if self.server.address_family==socket.AF_INET6 else 4
        if port!=53:record(path="direct",kind="udp-receive",port=port,family=family)
        ans=reply(data,"direct",port,"udp",family)
        if ans:
            try:sock.sendto(ans,self.client_address)
            except OSError:pass

def exact(sock,n):
    b=b""
    while len(b)<n:
        x=sock.recv(n-len(b))
        if not x:raise EOFError()
        b+=x
    return b
def addr_stream(sock):
    typ=exact(sock,1)[0]
    if typ==1:raw=exact(sock,4); host=socket.inet_ntop(socket.AF_INET,raw)
    elif typ==4:raw=exact(sock,16); host=socket.inet_ntop(socket.AF_INET6,raw)
    elif typ==3:
        n=exact(sock,1); raw=n+exact(sock,n[0]);host=raw[1:].decode("ascii","replace")
    else:raise ValueError("bad address type")
    pb=exact(sock,2)
    return host,struct.unpack("!H",pb)[0],bytes([typ])+raw+pb
def addr_udp(packet):
    if len(packet)<5 or packet[:3]!=b"\x00\x00\x00":raise ValueError()
    typ=packet[3]; i=4
    if typ==1:n=4;host=socket.inet_ntop(socket.AF_INET,packet[i:i+n])
    elif typ==4:n=16;host=socket.inet_ntop(socket.AF_INET6,packet[i:i+n])
    elif typ==3:n=1+packet[i];host=packet[i+1:i+n].decode("ascii","replace")
    else:raise ValueError()
    i+=n
    port=struct.unpack("!H",packet[i:i+2])[0]
    return host,port,packet[:i+2],packet[i+2:]
def tls_sni(client):
    # Read a bounded TLS ClientHello, preserve all original bytes; do not
    # decrypt or change certificate validation. This gate is only for QA egress.
    wire=b""; hello=b""
    for _ in range(5):
        h=exact(client,5);n=int.from_bytes(h[3:5],"big")
        if h[0]!=22 or n>18432 or len(wire)+5+n>65536:raise ValueError("not a bounded TLS handshake")
        body=exact(client,n);wire+=h+body;hello+=body
        if len(hello)>=4 and len(hello)>=4+int.from_bytes(hello[1:4],"big"):break
    if len(hello)<42 or hello[0]!=1:raise ValueError("missing ClientHello")
    x=4+2+32; x+=1+hello[x]
    x+=2+int.from_bytes(hello[x:x+2],"big")
    x+=1+hello[x]
    end=x+2+int.from_bytes(hello[x:x+2],"big");x+=2
    while x+4<=end and x+4<=len(hello):
        typ=int.from_bytes(hello[x:x+2],"big");length=int.from_bytes(hello[x+2:x+4],"big");x+=4
        if typ==0 and length>=5:
            block=hello[x:x+length];i=2
            while i+3<=len(block):
                nt=block[i];nn=int.from_bytes(block[i+1:i+3],"big");i+=3
                if nt==0:return block[i:i+nn].decode("ascii").lower(),wire
                i+=nn
        x+=length
    raise ValueError("no SNI")
def forward_https(s,dst,port,server_port):
    if port!=443:return
    host,initial=tls_sni(s)
    if host not in PUBLIC_HOSTS:record(path="egress-denied",kind="tls",sni=host,port=port);return
    try:
        addr=ipaddress.ip_address(dst)
        if not addr.is_global:return
        target=str(addr)
    except ValueError:
        if dst.lower()!=host:return
        # Resolve only the validated SNI and prevent private-address egress.
        candidates=[r[4][0] for r in socket.getaddrinfo(host,443,0,socket.SOCK_STREAM) if ipaddress.ip_address(r[4][0]).is_global]
        if not candidates:return
        target=candidates[0]
    global example_count
    if host=="example.com" and server_port==39080:
        with lock:
            example_count+=1
            hold=example_count>=2
        if hold:
            record(path="fixture",kind="held-clienthello",sni=host,peer=server_port)
            s.settimeout(.5); started=time.monotonic()
            while time.monotonic()-started<40:
                try:
                    if not s.recv(8192):
                        record(path="fixture",kind="held-client-closed",sni=host,peer=server_port);return
                except socket.timeout:continue
                except OSError:
                    record(path="fixture",kind="held-client-closed",sni=host,peer=server_port);return
            record(path="fixture",kind="held-timeout",sni=host,peer=server_port);return
    up=down=0;limit=512*1024;started=time.monotonic();start_ns=time.time_ns()
    try:
        with socket.create_connection((target,443),5) as remote:
            remote.settimeout(4);s.settimeout(4)
            remote.sendall(initial);up=len(initial)
            active=[s,remote]
            while active and time.monotonic()-started<30 and up+down<limit:
                ready,_,_=select.select(active,[],[],12)
                if not ready:break
                for source in ready:
                    other=remote if source is s else s
                    data=source.recv(8192)
                    if not data:
                        active.remove(source)
                        try:other.shutdown(socket.SHUT_WR)
                        except OSError:pass
                        continue
                    other.sendall(data)
                    if source is s:up+=len(data)
                    else:down+=len(data)
        record(path="internet",kind="tls-relay",sni=host,dst=target,port=443,peer=server_port,up=up,down=down,start_ns=start_ns)
    except OSError as e:record(path="internet-error",kind="tls-relay",sni=host,dst=target,peer=server_port,up=up,down=down,start_ns=start_ns,error=type(e).__name__,detail=str(e)[:120])
class Observer(socketserver.BaseRequestHandler):
    def handle(self):
        s=self.request
        try:
            s.settimeout(3)
            if exact(s,1)!=b"\x05":return
            exact(s,exact(s,1)[0]);s.sendall(b"\x05\x00")
            ver,cmd,rsv=exact(s,3)
            if ver!=5:return
            dst,port,_=addr_stream(s)
            if cmd==1:
                s.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                if port==443:forward_https(s,dst,port,self.server.server_address[1]);return
                data=s.recv(2048);ans=reply(data,"proxy",port,"tcp",dst=dst)
                if ans:s.sendall(ans)
                return
            if cmd!=3:return
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
                u.bind(("127.0.0.1",0));relay=u.getsockname()[1]
                record(path="fixture",kind="udp-associate",peer=self.server.server_address[1],relay=relay)
                relay_address = socket.inet_aton("10.0.2.2" if self.server.server_address[1] in (39080,39084) else "127.0.0.1")
                s.sendall(b"\x05\x00\x00\x01"+relay_address+struct.pack("!H",relay))
                while True:
                    readable,_,_=select.select([u,s],[],[],8)
                    if not readable:return
                    if s in readable:
                        if not s.recv(1):return
                    if u in readable:
                        packet,client=u.recvfrom(65535)
                        try:host,port,header,payload=addr_udp(packet)
                        except (OSError,ValueError):continue
                        ans=reply(payload,"proxy",port,"udp",dst=host)
                        if ans:
                            try:u.sendto(header+ans,client)
                            except OSError as e:record(path="fixture-error",kind="udp-reply",relay=relay,error=str(e)[:120])
        except (OSError,ValueError,EOFError,IndexError):return

def run(server):
    threading.Thread(target=server.serve_forever,daemon=True).start()
    return server
servers=[]
for port in [53]+list(range(39100,39131)):
    for cls,addr,handler in [(TCP,"127.0.0.1",PhysicalTCP),(UDP,"127.0.0.1",PhysicalUDP),
       (TCP6,"::1",PhysicalTCP),(UDP6,"::1",PhysicalUDP)]:
        try:servers.append(run(cls((addr,port),handler)))
        except OSError as e:
            # Observer will only count a family/protocol with a positive baseline.
            record(path="setup",kind="bind-failed",port=port,addr=addr,error=str(e))
servers.append(run(TCP(("127.0.0.1",39090),Observer)))
# Direct SOCKS fixture for emulator guest; UDP relay address is guest-reachable.
servers.append(run(TCP(("127.0.0.1",39080),Observer)))
servers.append(run(TCP(("127.0.0.1",39084),Observer)))
print("LEAK_PEERS_READY",flush=True)
while True:time.sleep(60)
