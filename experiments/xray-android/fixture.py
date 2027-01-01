import re, base64, hashlib, http.server, json, pathlib, ssl, subprocess, sys, socket, socketserver, struct, threading
root=pathlib.Path(sys.argv[1]).resolve()
EXPECTED_CLIENT_VERSION=re.search(r"versionName\s+'([^']+)'",(pathlib.Path(__file__).parent/"app/build.gradle").read_text()).group(1).removesuffix("-test")
cert=root/"tls-cert.pem"
cert_key=root/"tls-key.pem"
subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-nodes","-days","1","-subj","/CN=fixture.test","-addext","subjectAltName=DNS:fixture.test,DNS:lan-vpn.test,IP:10.0.2.2,IP:198.18.0.1,IP:93.184.216.34","-keyout",str(cert_key),"-out",str(cert)], check=True)
private_pem=subprocess.check_output(["openssl","genpkey","-algorithm","X25519"])
priv_der=subprocess.check_output(["openssl","pkey","-outform","DER"],input=private_pem)
pub_der=subprocess.check_output(["openssl","pkey","-pubout","-outform","DER"],input=private_pem)
def enc(data): return base64.urlsafe_b64encode(data[-32:]).decode().rstrip("=")
private_key,public_key=enc(priv_der),enc(pub_der)
pin=hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
(root/"client-params.txt").write_text(public_key+"\n"+pin+"\n")
user={"id":"b020a110-e78c-4c64-a819-dfcd29b82ea8"}
tls={"certificates":[{"certificateFile":str(cert),"keyFile":str(cert_key)}]}
def inbound(port, network, security="none"):
    stream={"network":network,"security":security}
    if network=="xhttp": stream["xhttpSettings"]={"path":"/fixture","mode":"auto"}
    if network=="ws": stream["wsSettings"]={"path":"/fixture"}
    if network=="httpupgrade": stream["httpupgradeSettings"]={"path":"/fixture"}
    if network=="grpc": stream["grpcSettings"]={"serviceName":"fixture"}
    if security=="reality":
        stream["realitySettings"]={"target":"127.0.0.1:18445","serverNames":["fixture.test"],"privateKey":private_key,"shortIds":["0123456789abcdef"]}
    elif security=="tls": stream["tlsSettings"]=tls
    result={"listen":"127.0.0.1","port":port,"protocol":"vless","settings":{"clients":[user],"decryption":"none"},"streamSettings":stream}
    if port in (18450,18451,18457):result["tag"]="probe-transport-"+network
    return result
hy={"listen":"127.0.0.1","port":18449,"protocol":"hysteria","settings":{"version":2,"users":[{"auth":"fixture-password"}]},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":tls,"hysteriaSettings":{"version":2}}}
http_out={"tag":"http-fixture","protocol":"freedom","settings":{"redirect":"127.0.0.1:18080","firewall":[{"action":"allow","ip":["127.0.0.1/32"],"network":"tcp","port":"18080"},{"action":"block"}]}}
https_out={"tag":"https-fixture","protocol":"freedom","settings":{"redirect":"127.0.0.1:18456","firewall":[{"action":"allow","ip":["127.0.0.1/32"],"network":"tcp","port":"18456"},{"action":"block"}]}}
dns_out={"tag":"dns-fixture","protocol":"freedom","settings":{"redirect":"127.0.0.1:18053","firewall":[{"action":"allow","ip":["127.0.0.1/32"],"network":"udp","port":"18053"},{"action":"allow","ip":["127.0.0.1/32"],"network":"tcp","port":"18053"},{"action":"block"}]}}
vmess={"listen":"127.0.0.1","port":18452,"protocol":"vmess","settings":{"clients":[user]},"streamSettings":{"network":"tcp"}}
trojan={"listen":"127.0.0.1","port":18453,"protocol":"trojan","settings":{"clients":[{"password":"fixture-password"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":tls}}
ss={"listen":"127.0.0.1","port":18454,"protocol":"shadowsocks","settings":{"method":"aes-256-gcm","password":"fixture:password","network":"tcp,udp"}}
ss2022={"listen":"127.0.0.1","port":18455,"protocol":"shadowsocks","settings":{"method":"2022-blake3-aes-128-gcm","password":base64.b64encode(b"fixture-key-1234").decode(),"network":"tcp,udp"}}
server={"log":{"loglevel":"debug"},"inbounds":[inbound(18443,"tcp"),inbound(18444,"xhttp"),inbound(18446,"tcp","reality"),inbound(18447,"xhttp","reality"),inbound(18448,"xhttp","tls"),hy,inbound(18450,"ws","tls"),inbound(18451,"grpc","tls"),vmess,trojan,ss,ss2022,inbound(18457,"httpupgrade","tls")],"outbounds":[{"tag":"blocked","protocol":"blackhole","settings":{}},http_out,dns_out,https_out],"routing":{"rules":[{"type":"field","ip":["198.18.0.1/32","2001:db8:78::1/128"],"network":"tcp","port":"18080","outboundTag":"http-fixture"},{"type":"field","ip":["198.18.0.1/32","93.184.216.34/32","198.18.0.7/32"],"network":"tcp","port":"18456","outboundTag":"https-fixture"},{"type":"field","ip":["198.18.0.53/32","1.1.1.1/32","2606:4700:4700::1111/128"],"network":"tcp,udp","port":"53","outboundTag":"dns-fixture"}]}}

# Dedicated isolated manual select peers. The third port is deliberately absent.
for port,label in ((19510,"a"),(19511,"b")):
    peer=inbound(port,"tcp");peer["tag"]="clash-select-"+label;server["inbounds"].append(peer)

# Dedicated nested manual choice peers; no shared counter with old tests.
for port,label in ((19521,"a"),(19522,"b")):
    peer=inbound(port,"tcp");peer["tag"]="nested-select-"+label;server["inbounds"].append(peer)

# Isolated TLS health retry peers. No direct or provider request path.
for port in (19517,19518,19519,19520):
    tag="health-tls-"+str(port)
    server["outbounds"].append({"tag":tag,"protocol":"freedom","settings":{"redirect":"127.0.0.1:"+str(port),"firewall":[{"action":"allow","ip":["127.0.0.1/32"],"network":"tcp","port":str(port)},{"action":"block"}]}})
    server["routing"]["rules"].append({"type":"field","ip":["198.18.0.1/32"],"network":"tcp","port":str(port),"outboundTag":tag})

# Independent sing-box selector peers, separate from Clash choice verification.
for port,label in ((19513,"a"),(19514,"b")):
    peer=inbound(port,"tcp");peer["tag"]="sing-select-"+label;server["inbounds"].append(peer)

# Dedicated REALITY route-publication peers, separate from flat profiles.
for port,label in ((19630,"a"),(19631,"b")):
    peer=inbound(port,"tcp","reality");peer["tag"]="sing-reality-"+label;server["inbounds"].append(peer)

# Dedicated single-stream XHTTP probe peers, separate from TUN/matrix tests.
for port,alpn,label in ((19400,"h2","xhttp-h2"),(19401,"http/1.1","xhttp-h1")):
    probe=inbound(port,"xhttp","tls")
    probe["streamSettings"]["xhttpSettings"]["mode"]="stream-one"
    probe["streamSettings"]["tlsSettings"]={**tls,"alpn":[alpn]}
    probe["tag"]="probe-transport-"+label
    server["inbounds"].append(probe)

# Chain hop listens separately and can reach only dedicated synthetic final
# proxy endpoints. It cannot reach the HTTP test marker directly.
relay=inbound(18458,"tcp");relay["tag"]="chain-in"
server["inbounds"].append(relay)
for port in (18448,18453):
    tag="chain-target-"+str(port)
    server["outbounds"].append({"tag":tag,"protocol":"freedom","settings":{"redirect":"127.0.0.1:"+str(port),"firewall":[{"action":"allow","ip":["127.0.0.1/32"],"network":"tcp","port":str(port)},{"action":"block"}]}})
    server["routing"]["rules"].insert(0,{"type":"field","inboundTag":["chain-in"],"ip":["198.18.0.2/32"],"network":"tcp","port":str(port),"outboundTag":tag})
server["routing"]["rules"].insert(2,{"type":"field","inboundTag":["chain-in"],"outboundTag":"blocked"})
# Independent direct and tunnel responses for subscription-refresh proof.
# The same requested origin/URL resolves to a different local fixture only via Xray.
server["outbounds"].append({"tag":"active-sub-fixture","protocol":"freedom","settings":{"redirect":"127.0.0.1:18460","firewall":[{"action":"allow","ip":["127.0.0.1/32"],"network":"tcp","port":"18460"},{"action":"block"}]}})
server["routing"]["rules"].append({"type":"field","ip":["10.0.2.2/32"],"network":"tcp","port":"18456","outboundTag":"active-sub-fixture"})
# Exact provider-supplied empty gRPC service name and custom VLESS credential.
empty_grpc=inbound(18459,"grpc","tls")
empty_grpc["streamSettings"]["grpcSettings"]["serviceName"]=""
empty_grpc["settings"]["clients"]=[{"id":"fixture-custom"}]
server["inbounds"].append(empty_grpc)
# Authenticated SOCKS peer; the existing fixture routing allows only named
# local targets and the first outbound is blackhole.
server["inbounds"].append({"listen":"127.0.0.1","port":18461,"protocol":"socks","tag":"simple-socks",
    "settings":{"auth":"password","accounts":[{"user":"fixture","pass":"test:secret"}],"udp":True,"ip":"127.0.0.1"}})

# Independent strict HTTP CONNECT peer, not Xray's HTTP inbound, to verify
# proxy interoperability and authentication without any external egress.
proxy_tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
proxy_tls.load_cert_chain(str(cert),str(cert_key))
proxy_tls.set_alpn_protocols(["http/1.1"])
class ConnectPeer(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(8)
            conn=proxy_tls.wrap_socket(self.request,server_side=True) if self.server.server_address[1]==18463 else self.request
            with conn:
                # Read only one bounded CONNECT header, leaving tunneled bytes intact.
                header=b""
                while not header.endswith(b"\r\n\r\n") and len(header)<8192:
                    b=conn.recv(1)
                    if not b:return
                    header+=b
                if not header.endswith(b"\r\n\r\n"):return
                lines=header.decode("ascii").split("\r\n")
                method,authority,version=lines[0].split(" ")
                fields={}
                for row in lines[1:]:
                    if not row:continue
                    k,v=row.split(":",1);k=k.lower()
                    if k in fields:return
                    fields[k]=v.strip()
                expected="Basic "+base64.b64encode(b"fixture:test:secret").decode()
                if fields.get("proxy-authorization")!=expected:
                    conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=fixture\r\nContent-Length: 0\r\n\r\n")
                    print("SIMPLE_CONNECT_AUTH_REJECT",flush=True);return
                allowed={"198.18.0.1:18080":18080,"198.18.0.1:18456":18456,
                    "1.1.1.1:53":18053,"[2606:4700:4700::1111]:53":18053}
                if method!="CONNECT" or version not in ("HTTP/1.0","HTTP/1.1") or authority not in allowed:
                    conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");return
                with socket.create_connection(("127.0.0.1",allowed[authority]),timeout=5) as target:
                    conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    print("SIMPLE_CONNECT_AUTH_OK",self.server.server_address[1],flush=True)
                    # Diagnostic only: this disposable HTTPS CONNECT peer
                    # previously swallowed TLS/IO errors in both directions.
                    # Never log headers, credentials, payloads or certificate data.
                    trace=self.server.server_address[1]==18463 and allowed[authority]==18456
                    trace_id=self.client_address[1]
                    if trace:
                        print("CONNECT_HTTPS_TRACE_BEGIN id=%d"%trace_id,flush=True)
                    def copy(a,b,direction):
                        received=sent=0
                        outcome="eof"
                        operation="recv"
                        try:
                            while True:
                                operation="recv"
                                block=a.recv(16384)
                                if not block:break
                                received+=len(block)
                                operation="send"
                                b.sendall(block)
                                sent+=len(block)
                        except (OSError,ssl.SSLError) as exc:
                            outcome="%s:%s:%s:%s"%(operation,type(exc).__name__,getattr(exc,"errno",None),getattr(exc,"reason",None))
                        finally:
                            try:b.shutdown(socket.SHUT_WR)
                            except OSError:pass
                            if trace:
                                print("CONNECT_HTTPS_TRACE_END id=%d direction=%s received=%d sent=%d outcome=%s"%(trace_id,direction,received,sent,outcome),flush=True)
                    t=threading.Thread(target=copy,args=(target,conn,"down"),daemon=True);t.start()
                    copy(conn,target,"up");t.join(timeout=8)
                    if trace and t.is_alive():
                        print("CONNECT_HTTPS_TRACE_JOIN_TIMEOUT id=%d"%trace_id,flush=True)
        except (OSError,ValueError,UnicodeError,ssl.SSLError):pass
class ConnectServer(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
for port in (18462,18463):
    peer=ConnectServer(("127.0.0.1",port),ConnectPeer)
    threading.Thread(target=peer.serve_forever,daemon=True).start()


# Dedicated isolated test peers. The client uses different listener ports for
# OFF and ON, allowing independent wire evidence without any product logs.
server["inbounds"].append(inbound(18473,"tcp","tls"))
server["inbounds"].append({"listen":"127.0.0.1","port":18474,"protocol":"vmess",
    "settings":{"clients":[user]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":tls}})
fragment_targets={18464:18473,18465:18474,18466:18453,18467:18463,
                  18468:18473,18469:18474,18470:18453,18471:18463,18472:18463}
# Separate synthetic listener per run; each must show the exact outer TLS records.
for stress_port in range(19420,19432):
    fragment_targets[stress_port]=18463
# Separate tagged Xray peers distinguish successful payloads from TLS-only
# negative controls. All traffic stays on the loopback fixture's firewall.
fragment_transports=("tcp","ws","ws","grpc","grpc","httpupgrade","httpupgrade")
for mode in range(3):
    for i,network in enumerate(fragment_transports):
        front=18500+mode*len(fragment_transports)+i
        back=18600+mode*len(fragment_transports)+i
        peer=inbound(back,network,"tls")
        peer["tag"]="fragment-transport-"+str(front)
        server["inbounds"].append(peer)
        fragment_targets[front]=back
# VMess and Trojan dedicated protocol/transport peers with separate tags.
fragment_extra=(("tcp",True),("ws",False),("ws",True),("grpc",False),("grpc",True),("httpupgrade",False),("httpupgrade",True))
for mode in range(3):
    for pi,protocol in enumerate(("vmess","trojan")):
        for i,(network,chrome) in enumerate(fragment_extra):
            front=18800+mode*14+pi*7+i
            back=18900+mode*14+pi*7+i
            peer=inbound(back,network,"tls")
            peer["protocol"]=protocol
            peer["settings"]={"clients":[user if protocol=="vmess" else {"password":"fixture-password"}]}
            peer["tag"]="fragment-transport-"+str(front)
            server["inbounds"].append(peer)
            fragment_targets[front]=back
# VLESS XHTTP explicit modes with explicit TCP HTTP negotiation.
fragment_xhttp=[(xmode,alpn,chrome) for xmode in ("stream-one","stream-up","packet-up") for alpn in ("h2","http/1.1") for chrome in (False,True)]
for mode in range(3):
    for i,(xmode,alpn,chrome) in enumerate(fragment_xhttp):
        front=19000+mode*12+i
        back=19100+mode*12+i
        peer=inbound(back,"xhttp","tls")
        peer["streamSettings"]["xhttpSettings"]["mode"]=xmode
        peer["streamSettings"]["tlsSettings"]={**tls,"alpn":[alpn]}
        peer["tag"]="fragment-transport-"+str(front)
        server["inbounds"].append(peer)
        fragment_targets[front]=back
# Separate TCP VLESS Vision/TLS and REALITY peers, including TLS-only
# standard/Chrome and REALITY Chrome with/without Vision. Each positive or
# negative authentication case has a distinct routing witness.
fragment_vision=(("tls",True,False),("tls",True,True),("reality",False,True),("reality",True,True))
for mode in range(3):
    for i,(security,vision,chrome) in enumerate(fragment_vision):
        front=19200+mode*4+i
        back=19300+mode*4+i
        peer=inbound(back,"tcp",security)
        client={**user}
        if vision:client["flow"]="xtls-rprx-vision"
        peer["settings"]["clients"]=[client]
        peer["tag"]="fragment-transport-"+str(front)
        server["inbounds"].append(peer)
        fragment_targets[front]=back
class TLSRecordObserver:
    def __init__(self,port):
        self.port=port;self.pending=b"";self.hello=b"";self.records=0;self.done=False
    def observe(self,data):
        if self.done:return
        self.pending+=data
        if len(self.pending)>65536:self.done=True;return
        while len(self.pending)>=5:
            n=int.from_bytes(self.pending[3:5],"big")
            if self.pending[0]!=22 or self.pending[1]!=3 or n==0 or n>18432:
                self.done=True;return
            if len(self.pending)<5+n:return
            self.records+=1;self.hello+=self.pending[5:5+n];self.pending=self.pending[5+n:]
            if len(self.hello)>=4:
                length=int.from_bytes(self.hello[1:4],"big")
                if self.hello[0]!=1 or length>65532:self.done=True;return
                if len(self.hello)>=length+4:
                    self.done=True
                    print("FRAGMENT_CLIENT_HELLO port=%d records=%d"%(self.port,self.records),flush=True)
                    return
class FragmentRelay(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(12)
            port=self.server.server_address[1]
            observer=TLSRecordObserver(port)
            with socket.create_connection(("127.0.0.1",fragment_targets[port]),timeout=8) as target:
                target.settimeout(12)
                def copy(a,b,inspect=False):
                    try:
                        while True:
                            chunk=a.recv(16384)
                            if not chunk:break
                            if inspect:observer.observe(chunk)
                            b.sendall(chunk)
                    except OSError:pass
                    finally:
                        try:b.shutdown(socket.SHUT_WR)
                        except OSError:pass
                t=threading.Thread(target=copy,args=(target,self.request),daemon=True);t.start()
                copy(self.request,target,True);t.join(timeout=12)
        except OSError:pass
for port in fragment_targets:
    relay_server=ConnectServer(("127.0.0.1",port),FragmentRelay)
    threading.Thread(target=relay_server.serve_forever,daemon=True).start()

# A REALITY destination must handle simultaneous TLS handshakes. openssl
# s_server -www handles a single connection at a time; Android's background
# probes can otherwise hold it open and starve the actual test connection.
decoy_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
decoy_context.minimum_version=ssl.TLSVersion.TLSv1_3
decoy_context.maximum_version=ssl.TLSVersion.TLSv1_3
decoy_context.load_cert_chain(str(cert),str(cert_key))
decoy_context.set_alpn_protocols(["h2"])
class RealityDecoyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        try:
            with decoy_context.wrap_socket(self.request,server_side=True) as conn:
                # A correctly established TLS connection may be a REALITY
                # handshake probe, not an HTTP request. Keep it bounded.
                conn.settimeout(3)
                conn.recv(4096)
        except (ssl.SSLError,OSError):
            pass
class ThreadedDecoy(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
decoy=ThreadedDecoy(("127.0.0.1",18445),RealityDecoyHandler)
threading.Thread(target=decoy.serve_forever,daemon=True).start()

(root/"server.json").write_text(json.dumps(server))
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in ("/check","/clash-select-a","/clash-select-b","/clash-select-dead","/clash-multi-a","/clash-multi-b","/clash-refresh-b1","/clash-refresh-b2","/clash-scheduled-b","/sing-select-fixed","/sing-select-single-route","/sing-select-a","/sing-select-b","/sing-select-default-b","/sing-select-default-user-a","/sing-select-denied","/sing-select-reality-single","/sing-select-reality-default","/sing-select-reality-override","/sing-select-reality-denied","/sing-select-catalog-fixed","/sing-select-catalog-default","/sing-select-catalog-override","/sing-select-catalog-denied","/nested-select-fixed","/nested-select-b","/nested-select-b-refresh","/nested-select-b-shrink-active","/nested-select-shrink-selected-a","/nested-select-dead","/nested-inline-fixed","/nested-inline-b","/nested-inline-all-b","/nested-inline-default-b","/nested-inline-default-user-a"): self.send_error(404); return
        body=b"VENTO_XRAY_FIXTURE_OK"
        self.send_response(200); self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)
def dns_response(packet,transport):
    if len(packet)<17 or packet[4:6]!=b'\x00\x01': return
    pos=12
    labels=[]
    while pos<len(packet) and packet[pos]:
        length=packet[pos]
        if length>63 or pos+1+length>=len(packet): return
        labels.append(packet[pos+1:pos+1+length])
        pos+=1+length
    pos+=1
    if pos+4>len(packet): return
    qtype,qclass=struct.unpack("!HH",packet[pos:pos+4])
    name=b".".join(labels).lower()
    answer=b""
    sing_names=(b"sing-selector-fixed.test",b"sing-selector-single-route.test",b"sing-selector-a.test",b"sing-selector-b.test",b"sing-selector-default-b.test",b"sing-selector-default-user-a.test",b"sing-selector-reality-single.test",b"sing-selector-reality-default.test",b"sing-selector-reality-override.test",b"sing-selector-catalog-fixed.test",b"sing-selector-catalog-default.test",b"sing-selector-catalog-override.test")
    if name in sing_names and qclass==1 and qtype==1:
        data=socket.inet_pton(socket.AF_INET,"198.18.0.1")
        answer=b"\xc0\x0c"+struct.pack("!HHIH",qtype,1,0,len(data))+data
    if name in (b"vento-fixture.test",b"lan-vpn.test",b"lan-private.test") and qclass==1:
        if qtype==1: data=socket.inet_pton(socket.AF_INET,{b"vento-fixture.test":"198.18.0.1",b"lan-vpn.test":"93.184.216.34",b"lan-private.test":"10.0.2.2"}[name])
        elif qtype==28 and name==b"vento-fixture.test": data=socket.inet_pton(socket.AF_INET6,"2001:db8:78::1")
        else: data=b""
        if data:
            answer=b"\xc0\x0c"+struct.pack("!HHIH",qtype,1,0,len(data))+data
    flags=0x8180 if name in (b"vento-fixture.test",b"lan-vpn.test",b"lan-private.test")+sing_names else 0x8183
    response=packet[:2]+struct.pack("!HHHHH",flags,1,int(bool(answer)),0,0)+packet[12:pos+4]+answer

    print("DNS",name,qtype,"answered",bool(answer),"transport",transport,flush=True)
    return response
class DnsHandler(socketserver.BaseRequestHandler):
    def handle(self):
        packet,sock=self.request
        answer=dns_response(packet,"UDP")
        if answer:sock.sendto(answer,self.client_address)
class DnsTcpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(4)
            def exact(n):
                b=b""
                while len(b)<n:
                    block=self.request.recv(n-len(b))
                    if not block:raise EOFError()
                    b+=block
                return b
            packet=exact(struct.unpack("!H",exact(2))[0])
            answer=dns_response(packet,"TCP")
            if answer:self.request.sendall(struct.pack("!H",len(answer))+answer)
        except (OSError,ValueError,EOFError):pass
class DnsTcpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
dns=socketserver.ThreadingUDPServer(("127.0.0.1",18053),DnsHandler)
dns_tcp=DnsTcpServer(("127.0.0.1",18053),DnsTcpHandler)
threading.Thread(target=dns.serve_forever,daemon=True).start()
threading.Thread(target=dns_tcp.serve_forever,daemon=True).start()
class SubscriptionHandler(http.server.BaseHTTPRequestHandler):
    updates=0
    active_direct_updates=0
    active_proxy_updates=0
    fallback_version=0
    optout_requests=0
    clash_direct=0
    clash_vpn=0
    nested_direct=0
    nested_vpn=0
    nested_select_vpn=0
    registered_hwid=None
    lock=threading.Lock()
    def do_HEAD(self):
        if self.server.server_port==18456 and re.fullmatch(r"/fragment-https-stress-194(?:2[0-9]|3[01])",self.path):
            self.send_response(204);self.send_header("Content-Length","0");self.end_headers();return
        if self.path in ("/probe-head","/probe-remote-head") and self.server.server_port==18456:
            self.send_response(204);self.send_header("Content-Length","0");self.end_headers();return
        if self.path!="/auto204": self.send_error(404);return
        self.send_response(204);self.send_header("Content-Length","0");self.end_headers()
    def do_GET(self):
        from urllib.parse import urlsplit
        path=urlsplit(self.path)
        if path.path=="/auto204":
            self.send_response(204);self.send_header("Content-Length","0");self.end_headers();return
        if self.server.server_port==18456 and path.path in ("/probe-get","/probe-remote-get","/probe-forbidden","/probe-status","/probe-redirect"):
            status=204 if path.path in ("/probe-get","/probe-remote-get","/probe-forbidden") else 200 if path.path=="/probe-status" else 302
            self.send_response(status)
            if status==302:self.send_header("Location","/probe-forbidden")
            self.send_header("Content-Length","0");self.end_headers();return
        if path.path=="/probe-remote-hold" and self.server.server_port==18456:
            import time
            self.log_message("REMOTE_PROBE_HOLD_RECEIVED")
            time.sleep(8)
            try:
                self.send_response(204);self.send_header("Content-Length","0");self.end_headers()
            except (BrokenPipeError,ConnectionResetError):pass
            return
        if path.path=="/vision-payload" and self.server.server_port==18456:
            body=b"VENTO_VISION_PAYLOAD_0123456789\n"*16384
            self.send_response(200);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body);return
        if path.path=="/lan-share-ok" and self.server.server_port==18456:
            self.send_response(204);self.send_header("X-Vento-Lan-Fixture","yes");self.send_header("Content-Length","0");self.end_headers();return
        if path.path=="/lan-hold" and self.server.server_port==18456:
            import time
            self.send_response(200);self.send_header("X-Vento-Lan-Fixture","yes");self.send_header("Content-Length","2");self.end_headers()
            self.wfile.write(b"A");self.wfile.flush()
            time.sleep(12)
            try:self.wfile.write(b"B");self.wfile.flush()
            except (BrokenPipeError,ConnectionResetError,ssl.SSLError):pass
            return
        if path.path in ("/scheduled/success","/scheduled/partial","/scheduled/denied","/scheduled/hold","/scheduled/job","/scheduled/job-hold","/scheduled/background","/scheduled/interval-hold","/scheduled/disabled","/scheduled/optout","/scheduled/slow"):
            mode=path.path.rsplit("/",1)[1]
            proxied=self.server.server_port==18460
            if mode=="optout" and proxied:
                with self.lock:
                    SubscriptionHandler.optout_requests+=1
                    attempt=SubscriptionHandler.optout_requests
                mode="optout-hold" if attempt==1 else "optout-manual"
            print("SCHEDULED_SUBSCRIPTION route="+("VPN" if proxied else "DIRECT")+" mode="+mode,flush=True)
            if not proxied:
                self.send_error(403);return
            if mode=="denied":
                self.send_response(429);self.send_header("Content-Length","0");self.end_headers();return
            def uri(name):
                return "vless://"+user["id"]+"@10.0.2.2:18443?encryption=none&type=tcp&security=none#"+name
            names=["Scheduled-original"] if mode=="partial" else ["Scheduled-new","Scheduled-original"]
            if mode in ("job","job-hold"):names=["Job-B","Job-A"] if mode=="job" else ["Hold-B","Hold-A"]
            if mode=="background":names=["Background-B","Background-A"]
            if mode=="interval-hold":names=["Interval-B","Interval-A"]
            if mode in ("optout-hold","optout-manual"):names=["Optout-B","Optout-A"]
            body="\n".join(uri(name) for name in names).encode()
            self.send_response(200);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.flush()
            if mode in ("hold","job-hold","interval-hold","optout-hold"):
                import time
                self.wfile.write(body[:16]);self.wfile.flush()
                time.sleep(8)
                try:self.wfile.write(body[16:])
                except (BrokenPipeError,ConnectionResetError,ssl.SSLError):pass
            else:self.wfile.write(body)
            return
        if path.path.startswith("/nested-select/"):
            import base64
            proxied=self.server.server_port==18460
            route="VPN" if proxied else "DIRECT"
            kind=path.path.rsplit("/",1)[1]
            identifying=("x-hwid","x-device-os","x-ver-os","authorization","cookie","referer")
            if kind=="root":
                if path.query!="token=fixture" or not all(self.headers.get(k) for k in identifying[:3]):
                    self.send_error(403);return
            elif path.query or any(self.headers.get(k) is not None for k in identifying):
                print("NESTED_SELECT_IDENTIFYING_LEAF",flush=True);self.send_error(403);return
            print(f"NESTED_SELECT_FIXTURE route={route} kind={kind}",flush=True)
            if kind=="root":
                order="a, b"
                if proxied:
                    with self.lock:
                        SubscriptionHandler.nested_select_vpn+=1
                        order="b, a" if SubscriptionHandler.nested_select_vpn==1 else "a"
                body=(
                    "proxy-groups:\n"
                    "  - {name: Nested Fixed, type: select, use: [a]}\n"
                    "  - {name: Nested Manual, type: select, use: ["+order+"]}\n"
                    "  - {name: Nested Dynamic, type: url-test, use: [a, b]}\n"
                    "  - {name: Nested Dead, type: select, use: [dead]}\n"
                    "proxy-providers:\n"
                    "  a: {type: http, url: /nested-select/a}\n"
                    "  b: {type: http, url: /nested-select/b}\n"
                    "  dead: {type: http, url: /nested-select/dead}\n"
                ).encode()
            elif kind in ("a","b","dead"):
                port={"a":19521,"b":19522,"dead":19523}[kind]
                name={"a":"Nested%20Peer%20A","b":"Nested%20Peer%20B","dead":"Nested%20Peer%20Dead"}[kind]
                def uri():return ("vless://"+user["id"]+"@10.0.2.2:"+str(port)+"?encryption=none&type=tcp&security=none#"+name).encode()
                body=base64.b64encode(uri()) if kind=="b" else uri()
            else:
                self.send_error(403);return
            self.send_response(200);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body);return
        if path.path.startswith("/nested/"):
            import base64
            proxied=self.server.server_port==18460
            route="VPN" if proxied else "DIRECT"
            kind=path.path.rsplit("/",1)[1]
            root=kind in ("start","root","unsafe")
            identifying=("x-hwid","x-device-os","x-ver-os","authorization","cookie","referer")
            if root:
                if path.query!="token=fixture" or not all(self.headers.get(k) for k in identifying[:3]):
                    self.send_error(403);return
            elif path.query or any(self.headers.get(k) is not None for k in identifying):
                print("NESTED_FIXTURE_IDENTIFYING_LEAF",flush=True);self.send_error(403);return
            print(f"NESTED_FIXTURE route={route} kind={kind}",flush=True)
            if kind=="start":
                self.send_response(302);self.send_header("Location","/nested/root?token=fixture");self.send_header("Content-Length","0");self.end_headers();return
            def uri(name):
                return "vless://"+user["id"]+"@10.0.2.2:18443?encryption=none&type=tcp&security=none#"+name
            if kind in ("root","unsafe"):
                if kind=="root":
                    with self.lock:
                        if proxied:SubscriptionHandler.nested_vpn+=1
                        else:SubscriptionHandler.nested_direct+=1
                second="/nested/encoded" if kind=="root" else "https://127.0.0.1:18456/nested/foreign"
                body=(
                    "proxies:\n"
                    "  - {name: Nested root, type: vless, server: 10.0.2.2, port: 18443, uuid: "+user["id"]+"}\n"
                    "proxy-groups:\n"
                    "  - {name: Nested AUTO, type: url-test, use: [plain, inline, encoded]}\n"
                    "proxy-providers:\n"
                    "  plain: {type: http, url: plain, interval: 90000}\n"
                    "  inline:\n"
                    "    type: inline\n"
                    "    payload:\n"
                    "      - {name: Nested inline, type: vless, server: 10.0.2.2, port: 18443, uuid: "+user["id"]+"}\n"
                    "  encoded: {type: http, url: '"+second+"'}\n"
                ).encode()
            elif kind=="plain":
                body=(uri("Nested%20plain%20A")+"\n"+uri("Nested%20plain%20B")+"\n"+"tuic://fixture@10.0.2.2:18443#Nested%20unsupported").encode()
            elif kind=="encoded":
                if proxied and SubscriptionHandler.nested_vpn>=2:
                    self.send_response(503);self.send_header("Content-Length","0");self.end_headers();return
                body=base64.b64encode(uri("Nested%20Base64").encode())
            else:
                self.send_error(403);return
            self.send_response(200);self.send_header("Content-Length",str(len(body)))
            if root:
                self.send_header("profile-title","Nested fixture")
                self.send_header("subscription-userinfo","upload=120; download=345; total=1000000; expire=1924992000")
            self.end_headers();self.wfile.write(body);return
        if path.path in ("/clash-scheduled/same","/clash-scheduled/changed"):
            proxied=self.server.server_port==18460
            mode=path.path.rsplit("/",1)[1]
            print("CLASH_SCHEDULED_SUBSCRIPTION route="+("VPN" if proxied else "DIRECT")+" mode="+mode,flush=True)
            if not proxied:
                self.send_error(403);return
            config={"proxy-groups":[{"name":"Scheduled choice","type":"select","proxies":["Choice B","Choice A"]}],"proxies":[
                {"name":"Choice A","type":"vless","server":"10.0.2.2","port":19512 if mode=="changed" else 19510,"uuid":user["id"]},
                {"name":"Choice B","type":"vless","server":"10.0.2.2","port":19511,"uuid":user["id"]}
            ]}
            body=json.dumps(config,ensure_ascii=False).encode()
            self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body);return
        if path.path=="/clash-choice":
            proxied=self.server.server_port==18460
            with self.lock:
                if proxied:
                    SubscriptionHandler.clash_vpn+=1
                    version=SubscriptionHandler.clash_vpn
                else:
                    SubscriptionHandler.clash_direct+=1
                    version=SubscriptionHandler.clash_direct
            print("CLASH_CHOICE_SUBSCRIPTION route="+("VPN" if proxied else "DIRECT")+" request="+str(version),flush=True)
            if (not proxied and version!=1) or (proxied and version>2):
                self.send_error(403);return
            members=["Choice B","Choice A"] if proxied else ["Choice A","Choice B"]
            config={"proxy-groups":[{"name":"Remote choice","type":"select","proxies":members}],"proxies":[
                {"name":"Choice A","type":"vless","server":"10.0.2.2","port":19510,"uuid":user["id"]},
                {"name":"Choice B","type":"vless","server":"10.0.2.2","port":19512 if proxied and version==2 else 19511,"uuid":user["id"]}
            ]}
            body=json.dumps(config,ensure_ascii=False).encode()
            self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body);return
        if path.path=="/active":
            proxied=self.server.server_port==18460
            with self.lock:
                if proxied:
                    SubscriptionHandler.active_proxy_updates+=1
                    version=SubscriptionHandler.active_proxy_updates
                else:
                    SubscriptionHandler.active_direct_updates+=1
                    version=SubscriptionHandler.active_direct_updates
            print("ACTIVE_SUBSCRIPTION route="+("VPN" if proxied else "DIRECT")+" request="+str(version),flush=True)
            # Direct returns only one row; tunnel returns a distinct two-row
            # response. Further direct requests are forbidden by fixture policy.
            if not proxied and version!=1:
                self.send_error(403);return
            def uri(name):
                return "vless://"+user["id"]+"@10.0.2.2:18443?encryption=none&type=tcp&security=none#"+name
            names=["Active-original"]
            if proxied:names.insert(0,"Active-refresh")
            if proxied and version>=2:names.insert(0,"Active-must-not-save")
            body="\n".join(uri(name) for name in names).encode()
            self.send_response(200);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.flush()
            if proxied and version>=2:
                import time
                time.sleep(6)
            try:self.wfile.write(body)
            except (BrokenPipeError,ConnectionResetError,ssl.SSLError):pass
            return
        if path.path.startswith(("/hwid","/denied","/fallback")):
            import re
            def uri(name):
                return "vless://"+user["id"]+"@10.0.2.2:18443?encryption=none&type=tcp&security=none#"+name
            def document(name):
                return {"remarks":name,"outbounds":[{"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"10.0.2.2","port":18443,"users":[{"id":user["id"],"encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"none"}}]}
            def reply(body,headers=None):
                self.send_response(200);self.send_header("Content-Length",str(len(body)))
                for k,v in (headers or {}).items(): self.send_header(k,v)
                self.end_headers();self.wfile.write(body)
            hwid=self.headers.get("x-hwid","")
            if not re.fullmatch(r"[a-zA-Z0-9=-]{10,64}",hwid):
                reply(b"",{"x-hwid-not-supported":"true"});return
            with self.lock:
                if SubscriptionHandler.registered_hwid is None: SubscriptionHandler.registered_hwid=hwid
                matched=hwid==SubscriptionHandler.registered_hwid
            if not matched:
                reply(b"",{"x-hwid-max-devices-reached":"true"});return
            if self.headers.get("User-Agent")!="Vento-Xray-Test/"+EXPECTED_CLIENT_VERSION:
                self.send_error(403);return
            if path.path=="/denied-base64":
                import base64
                notice=base64.b64encode(b"Device limit reached").decode()
                reply(uri("Not-authorized").encode(),{"announce":"base64:"+notice});return
            if path.path.startswith("/denied"):
                reply(b"",{"x-hwid-max-devices-reached":"true"});return
            if path.path=="/hwid":
                reply(uri("HWID-base").encode(),{"announce":"Device limit: 3 per account"});return
            if path.path=="/hwid/json":
                reply(json.dumps({"configs":[document("HWID-A"),document("HWID-B")]}).encode());return
            if path.path=="/fallback":
                if SubscriptionHandler.fallback_version!=0: self.send_error(429);return
                reply("\n".join(uri("Base-"+str(n)) for n in range(8)).encode());return
            if path.path=="/fallback/json":
                with self.lock:
                    SubscriptionHandler.fallback_version+=1
                    version=SubscriptionHandler.fallback_version
                if version==2: self.send_error(404);return
                count=31 if version==1 else 12
                reply(json.dumps({"configs":[document("Provider-"+str(n)) for n in range(count)]}).encode());return
            self.send_error(404);return
        if path.path in ("/formats","/formats/json","/formats/singbox","/sb","/sb/singbox"):
            if path.query!="token=fixture%2Fvalue": self.send_error(403); return
            def uri(name):
                return "vless://"+user["id"]+"@10.0.2.2:18443?encryption=none&type=tcp&security=none#"+name
            def doc(name):
                return {"remarks":name,"outbounds":[{"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"10.0.2.2","port":18443,"users":[{"id":user["id"],"encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"none"}},{"protocol":"freedom","tag":"direct"}]}
            def sing(name):
                return {"type":"vless","tag":name,"server":"10.0.2.2","server_port":18443,"uuid":user["id"]}
            if path.path=="/formats/json": body=json.dumps({"configs":[doc("Finland #2"),doc("Poland #1"),doc("LTE Germany")]}).encode()
            elif path.path=="/formats/singbox": body=json.dumps({"outbounds":[sing("Small alternate")]}).encode()
            elif path.path=="/sb/singbox": body=json.dumps({"outbounds":[sing("Sweden"),sing("Netherlands")]}).encode()
            else: body=uri("Partial").encode()
            self.send_response(200);self.send_header("Content-Length",str(len(body)));self.send_header("profile-title","Fixture formats");self.end_headers();self.wfile.write(body);return
        if self.path not in ("/sub1","/sub2"): self.send_error(404); return
        def link(port,name):
            return "vless://"+user["id"]+"@10.0.2.2:"+str(port)+"?encryption=none&type=tcp&security=none#"+name
        if self.path=="/sub1":
            with self.lock:
                SubscriptionHandler.updates+=1
                version=SubscriptionHandler.updates
            rows=[link(18443,"Alpha")]
            if version==2: rows.insert(0,link(18444,"Alpha%20updated"))
            if version>=3: rows.append("tuic://fixture-unavailable@10.0.2.2:18457")
            title="Fixture Alpha"
        else:
            rows=[link(18443,"Beta")]
            title="Fixture Beta"
        body="\n".join(rows).encode()
        self.send_response(200);self.send_header("Content-Length",str(len(body)));self.send_header("profile-title",title)
        if self.path=="/sub1":
            import base64
            self.send_header("announce","base64:"+base64.b64encode(b"First provider line\nSecond provider line").decode())
            self.send_header("subscription-userinfo","upload=120; download=345; total=1000000; expire=1924992000")
            self.send_header("profile-update-interval","6")
        self.end_headers();self.wfile.write(body)
subscription=http.server.ThreadingHTTPServer(("127.0.0.1",18456),SubscriptionHandler)
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(str(cert),str(cert_key))
subscription.socket=context.wrap_socket(subscription.socket,server_side=True)
threading.Thread(target=subscription.serve_forever,daemon=True).start()
active_proxy_subscription=http.server.ThreadingHTTPServer(("127.0.0.1",18460),SubscriptionHandler)
active_proxy_subscription.socket=context.wrap_socket(active_proxy_subscription.socket,server_side=True)
threading.Thread(target=active_proxy_subscription.serve_forever,daemon=True).start()
# First health TLS attempt receives ClientHello, then stalls before any
# HTTP bytes. The retry must make a separate authenticated TLS connection.
class HealthTLS(socketserver.BaseRequestHandler):
    def handle(self):
        port=self.server.server_address[1]
        with self.server.lock:
            self.server.attempts+=1
            attempt=self.server.attempts
        print(f"HEALTH_TLS_ACCEPT port={port} attempt={attempt}",flush=True)
        self.request.settimeout(8)
        try:
            if port==19517 and attempt==1:
                data=self.request.recv(4096)
                if data and data[0]==22:
                    print("HEALTH_TLS_FIRST_CLIENT_HELLO",flush=True)
                    threading.Event().wait(6.5)
                return
            if port==19520 and attempt==1:
                data=self.request.recv(4096)
                if data and data[0]==22:
                    print("HEALTH_TLS_FIRST_RESET_CLIENT_HELLO",flush=True)
                    self.request.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack("ii",1,0))
                    self.request.close()
                return
            with context.wrap_socket(self.request,server_side=True) as conn:
                body=b""
                while not body.endswith(b"\r\n\r\n") and len(body)<8192:
                    b=conn.recv(1)
                    if not b:return
                    body+=b
                if body.split(b"\r\n",1)[0]!=b"GET /auto204 HTTP/1.1":return
                code=503 if port==19518 else 204
                print(f"HEALTH_TLS_HTTP port={port} attempt={attempt} code={code}",flush=True)
                conn.sendall(("HTTP/1.1 "+("503 Unavailable" if code==503 else "204 No Content")+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").encode())
        except (OSError,ssl.SSLError):
            if port==19519:print("HEALTH_TLS_UNTRUSTED_REJECTED",flush=True)
class HealthTLSServer(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
for port in (19517,19518,19519,19520):
    peer=HealthTLSServer(("127.0.0.1",port),HealthTLS)
    peer.attempts=0
    peer.lock=threading.Lock()
    threading.Thread(target=peer.serve_forever,daemon=True).start()
http.server.ThreadingHTTPServer(("127.0.0.1",18080),Handler).serve_forever()

