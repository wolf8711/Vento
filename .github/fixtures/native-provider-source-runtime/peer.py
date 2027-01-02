"""Controlled CI-only SOCKS/TLS peer. No external forwarding or DNS."""
import json, socket, socketserver, ssl, threading, select, sys, time, re
from pathlib import Path
out, cert, key = sys.argv[1:]
lock = threading.Lock()
# First payload through A changes only the controlled peer availability.
# Existing accepted relay stays alive until its own EOF; no replay.
failover = threading.Event()
launch_holds = set()
dual = {}
nested_roots = {}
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
    lines=b.split(b"\r\n")
    names={line.split(b":",1)[0].strip().lower() for line in lines[1:] if b":" in line}
    return lines[0].decode("ascii").split(" ")[1], names
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(4)
            with tls.wrap_socket(self.request,server_side=True) as s:
                p,headers=path(s)
                if self.server.leaf=="REFRESH":
                    if p.startswith("/nested-catalog/"):
                        import uuid
                        nonce=str(uuid.UUID(p.rsplit("/",1)[1]))
                        if p!="/nested-catalog/"+nonce:return
                        with lock:
                            sequence=nested_roots.get(nonce,0)+1
                            nested_roots[nonce]=sequence
                        if sequence>2:
                            log(kind="nested_unexpected_root",nonce=nonce)
                            return
                        body=(f"proxy-providers:\n  z_plain:\n    type: http\n    url: /nested-leaf/{nonce}/plain\n"
                              f"  a_encoded:\n    type: http\n    url: /nested-leaf/{nonce}/base64\n"
                              "proxy-groups:\n- {name: AUTO Mobile, type: fallback, use: [z_plain, a_encoded]}\n").encode()
                        log(kind="nested_root",nonce=nonce,sequence=sequence,bytes=len(body))
                        s.sendall((f"HTTP/1.1 200 OK\r\nContent-Type: application/x-yaml\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()+body)
                        return
                    if p.startswith("/nested-leaf/"):
                        import uuid,base64
                        _,_,raw,kind=p.split("/") if p.count("/")==3 else ("","","","")
                        nonce=str(uuid.UUID(raw))
                        if kind not in {"plain","base64"} or p!=f"/nested-leaf/{nonce}/{kind}":return
                        with lock:sequence=nested_roots.get(nonce,0)
                        identifying=bool(headers.intersection({b"x-hwid",b"x-device-os",b"x-device-model",b"x-ver-os",b"x-client",b"authorization",b"cookie"}))
                        if sequence not in {1,2}:return
                        if sequence==2 and kind=="base64":
                            log(kind="nested_leaf_rejected",nonce=nonce,sequence=sequence,format=kind,identifying=identifying)
                            s.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            return
                        prefix="Plain" if kind=="plain" else "Base64"
                        a=uuid.uuid5(uuid.UUID(nonce),kind+"-a")
                        b=uuid.uuid5(uuid.UUID(nonce),kind+"-b")
                        body=(f"vless://{a}@192.0.2.20:443?security=tls&type=tcp#Nested%20{prefix}%20A\n"
                              f"vless://{b}@192.0.2.21:443?security=tls&type=tcp#Nested%20{prefix}%20B\n").encode()
                        if kind=="base64":body=base64.urlsafe_b64encode(body).rstrip(b"=")
                        log(kind="nested_leaf",nonce=nonce,sequence=sequence,format=kind,identifying=identifying,bytes=len(body))
                        s.sendall((f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()+body)
                        return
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
                elif re.fullmatch(r"/held-tcp/[a-f0-9]{32}",p):
                    nonce=p.rsplit("/",1)[1]
                    leaf=self.server.leaf
                    log(kind="held_tcp_prefix",leaf=leaf,nonce=nonce)
                    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 32768\r\nConnection: close\r\n\r\n"+f"{leaf}:{nonce}".encode())
                    start=time.monotonic()
                    s.settimeout(7)
                    try:
                        data=s.recv(1)
                        if data:log(kind="held_tcp_unexpected_data",leaf=leaf,nonce=nonce)
                        else:log(kind="held_tcp_closed",leaf=leaf,nonce=nonce,ms=round(1000*(time.monotonic()-start)))
                    except (ssl.SSLEOFError,ConnectionResetError):
                        log(kind="held_tcp_closed",leaf=leaf,nonce=nonce,ms=round(1000*(time.monotonic()-start)))
                    except OSError:
                        log(kind="held_tcp_close_failed",leaf=leaf,nonce=nonce)
                elif p.startswith("/traffic/") and len(p)==41 and p[9:].isalnum():
                    nonce=p[9:];body=f"{self.server.leaf}:{nonce}".encode()
                    log(kind="payload",leaf=self.server.leaf,nonce=nonce)
                    s.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()+body)
                    if self.server.leaf=="A" and not failover.is_set():
                        failover.set(); log(kind="peer_switch", before="A", after="B")
        except (OSError, EOFError, ValueError):pass
class DirectUdp(socketserver.BaseRequestHandler):
    def handle(self):
        data,_=self.request
        log(kind="udp_direct",leaf="DIRECT",size=len(data))
class UdpServer(socketserver.ThreadingUDPServer):
    allow_reuse_address=True
    daemon_threads=True
class Socks(socketserver.BaseRequestHandler):
    def udp(self,s,host,port):
        # Only the single synthetic destination is allowed. No external
        # forwarding, arbitrary payload or protocol. A live TCP association
        # is required before every datagram.
        # Pinned SagerNet/sing fdbcdfd4788f ClientHandshake5 rewrites
        # private IPv4 UDP destinations to ::1:0 for ASSOCIATE. This is
        # only a control placeholder; it does not change the UDP target.
        if (host,port) != ("::1",0):
            s.sendall(b"\x05\x05\x00\x01"+b"\x00"*6);return
        if (self.server.leaf=="A") == failover.is_set():
            log(kind="udp_unavailable",leaf=self.server.leaf)
            s.sendall(b"\x05\x05\x00\x01"+b"\x00"*6);return
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as relay:
            relay.bind(("127.0.0.1",0))
            relay_port=relay.getsockname()[1]
            header=b"\x00\x00\x00\x01"+socket.inet_aton("10.0.2.2")+(38095).to_bytes(2,"big")
            s.sendall(b"\x05\x00\x00\x01"+b"\x00"*4+relay_port.to_bytes(2,"big"))
            log(kind="udp_assoc",leaf=self.server.leaf)
            nonce=None
            deadline=time.monotonic()+12
            while time.monotonic()<deadline:
                readable,_,_=select.select([s,relay],[],[],max(0,deadline-time.monotonic()))
                if s in readable:
                    if not s.recv(1):
                        log(kind="udp_closed",leaf=self.server.leaf,nonce=nonce)
                    else:log(kind="udp_bad_control",leaf=self.server.leaf)
                    return
                if relay not in readable:break
                data,client=relay.recvfrom(1024)
                match=re.fullmatch(b"VENTO-UDP:([a-f0-9]{32})",data[len(header):])
                if client[0]!="127.0.0.1" or not data.startswith(header) or match is None or nonce is not None:
                    log(kind="udp_bad_payload",leaf=self.server.leaf)
                    return
                nonce=match.group(1).decode("ascii")
                log(kind="udp_payload",leaf=self.server.leaf,nonce=nonce)
                relay.sendto(header+(self.server.leaf+":"+nonce).encode("ascii"),client)
            log(kind="udp_timeout",leaf=self.server.leaf,nonce=nonce)

    def handle(self):
        s=self.request
        try:
            s.settimeout(5)
            if readn(s,1)!=b"\x05":return
            methods=readn(s,readn(s,1)[0])
            if 0 not in methods:return
            s.sendall(b"\x05\x00")
            req=readn(s,4)
            if req==b"\x05\x03\x00\x04":
                host=socket.inet_ntop(socket.AF_INET6,readn(s,16));port=int.from_bytes(readn(s,2),"big")
                destination="private-v4-loopback" if (host,port)==("::1",0) else "other"
                log(kind="udp_request",leaf=self.server.leaf,destination=destination)
                self.udp(s,host,port);return
            if req != b"\x05\x01\x00\x01":
                if req[1]==3:log(kind="udp_bad_header",leaf=self.server.leaf,version=req[0],reserved=req[2],address_type=req[3])
                return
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
                sent=received=0
                opened=time.monotonic()
                def zero_close(reason):
                    if port==38091 and sent==0 and received==0:
                        log(kind="zero_payload_close",leaf=self.server.leaf,reason=reason,
                            uplink=sent,downlink=received,ms=round(1000*(time.monotonic()-opened)))
                while True:
                    readable,_,_=select.select([s,dst],[],[],8)
                    if not readable:
                        zero_close("timeout")
                        return
                    for src in readable:
                        try:data=src.recv(65536)
                        except ConnectionResetError:
                            zero_close("client_reset" if src is s else "origin_reset")
                            return
                        if not data:
                            zero_close("client_eof" if src is s else "origin_eof")
                            return
                        if src is s:sent+=len(data)
                        else:received+=len(data)
                        (dst if src is s else s).sendall(data)
        except (OSError,EOFError,ValueError):pass
# Dedicated split-routing peer. No proxy forwarding or external name lookup.
# The raw target and SOCKS path must each emit a different exact terminal marker.
def split_payload(s,leaf):
    token=readn(s,44)
    found=re.fullmatch(b"VENTO-SPLIT:([a-f0-9]{32})",token)
    if found is None:
        log(kind="split_bad_payload",leaf=leaf);return
    nonce=found.group(1).decode("ascii")
    log(kind="split_payload",leaf=leaf,nonce=nonce)
    s.sendall(("PROXY::" if leaf=="PROXY" else "DIRECT:").encode("ascii")+found.group(1))
class SplitDirect(socketserver.BaseRequestHandler):
    def handle(self):
        try:self.request.settimeout(5);split_payload(self.request,"DIRECT")
        except (OSError,EOFError,ValueError):pass
class SplitSocks(socketserver.BaseRequestHandler):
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
            if (host,port)!=("10.0.2.2",38097):
                s.sendall(b"\x05\x05\x00\x01"+b"\x00"*6);return
            s.sendall(b"\x05\x00\x00\x01"+b"\x00"*6)
            split_payload(s,"PROXY")
        except (OSError,EOFError,ValueError):pass
class SourcePingWitness(socketserver.BaseRequestHandler):
    def handle(self):
        log(kind="source_ping_tcp",leaf=self.server.leaf)
servers=[]
for port,handler,leaf in [(38098,SourcePingWitness,"A"),(38099,SourcePingWitness,"B"),(38100,SourcePingWitness,"LARGE_A1"),(38101,SourcePingWitness,"LARGE_A2"),(38102,SourcePingWitness,"LARGE_B"),(38083,SplitSocks,"PROXY"),(38097,SplitDirect,"DIRECT"),(38090,Origin,"DIRECT"),(38091,Origin,"DIRECT"),(38092,Origin,"A"),(38093,Origin,"B"),(38094,Origin,"REFRESH"),(38081,Socks,"A"),(38082,Socks,"B")]:
    s=Server(("127.0.0.1",port),handler);s.leaf=leaf;servers.append(s)
    threading.Thread(target=s.serve_forever,daemon=True).start()
direct_udp=UdpServer(("127.0.0.1",38095),DirectUdp);servers.append(direct_udp)
threading.Thread(target=direct_udp.serve_forever,daemon=True).start()
print("READY",flush=True)
threading.Event().wait()



