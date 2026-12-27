#!/usr/bin/env python3
"""Disposable loopback physical peers and a separate SOCKS observation sink.
Never forwards any bytes to an external Internet destination."""
import argparse, json, socket, socketserver, struct, threading, time, select, sys
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("--out",required=True)
args=p.parse_args()
out=Path(args.out)
out.parent.mkdir(parents=True,exist_ok=True)
lock=threading.Lock()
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
def reply(data,path,port,kind,family=None,dst=None):
    if data.startswith(b"VLEAK|"):
        mark=data.decode("ascii","replace").strip()
        record(path=path,kind=kind,port=port,family=family,dst=dst,marker=mark)
        return ("DIRECT\n" if path=="direct" else "PROXY\n").encode()
    name,end=name_dns(data)
    if name and end and name.startswith("vlk-"):
        record(path=path,kind="dns",port=port,family=family,dst=dst,marker=name)
        return data[:2]+b"\x81\x83\x00\x01\x00\x00\x00\x00\x00\x00"+data[12:end]
    # System reachability probes get NXDOMAIN but are not client-leak markers.
    if name and end and port==53:
        return data[:2]+b"\x81\x83\x00\x01\x00\x00\x00\x00\x00\x00"+data[12:end]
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
                data=s.recv(2048);ans=reply(data,"proxy",port,"tcp",dst=dst)
                if ans:s.sendall(ans)
                return
            if cmd!=3:return
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
                u.bind(("127.0.0.1",0));relay=u.getsockname()[1]
                relay_address = socket.inet_aton("10.0.2.2" if self.server.server_address[1]==39080 else "127.0.0.1")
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
                        if ans:u.sendto(header+ans,client)
        except (OSError,ValueError,EOFError):return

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
print("LEAK_PEERS_READY",flush=True)
while True:time.sleep(60)
