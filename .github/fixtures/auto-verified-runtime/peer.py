"""Private SOCKS/DNS/TLS fixture; allowlisted loopback targets only."""
import ipaddress
import json
import select
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
from pathlib import Path

log_path, cert, key = sys.argv[1:]
lock = threading.Lock()
HOST = "fixture.vento.invalid"
ADDR = "192.0.2.71"
def record(**entry):
    with lock, open(log_path, "a") as out:
        out.write(json.dumps(entry, sort_keys=True) + "\n")

def exactly(sock, n):
    result = bytearray()
    while len(result) < n:
        b = sock.recv(n - len(result))
        if not b:
            raise EOFError()
        result.extend(b)
    return bytes(result)

class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(8)
            while True:
                q = exactly(self.request, struct.unpack("!H", exactly(self.request, 2))[0])
                if len(q) < 17 or struct.unpack("!H", q[4:6])[0] != 1:
                    raise ValueError("invalid DNS question")
                pos = 12
                labels = []
                while q[pos]:
                    length = q[pos]; pos += 1
                    if length > 63 or pos + length >= len(q):
                        raise ValueError("invalid DNS label")
                    labels.append(q[pos:pos+length].decode("ascii").lower()); pos += length
                pos += 1
                name = ".".join(labels)
                qtype, qclass = struct.unpack("!HH", q[pos:pos+4])
                if name != HOST or qclass != 1 or qtype not in (1, 28):
                    flags, answer = 0x8183, b""
                else:
                    flags = 0x8180
                    answer = (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4)
                            + socket.inet_aton(ADDR)) if qtype == 1 else b""
                response = q[:2] + struct.pack("!HHHHH", flags, 1, bool(answer), 0, 0) + q[12:pos+4] + answer
                self.request.sendall(struct.pack("!H", len(response)) + response)
                record(event="dns", name=name, qtype=qtype, answer=bool(answer))
        except (OSError, EOFError, ValueError, IndexError, struct.error):
            pass

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
def sni(sock, name, ctx):
    if name != HOST:
        raise ssl.SSLError("wrong SNI")
context.set_servername_callback(sni)

class TLS(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(8)
            with context.wrap_socket(self.request, server_side=True) as conn:
                data = bytearray()
                while not data.endswith(b"\r\n\r\n") and len(data) < 16384:
                    data.extend(exactly(conn, 1))
                lines = data.decode("ascii").split("\r\n")
                if lines[0] != "GET /proof HTTP/1.1" or "Host: " + HOST not in lines or "User-Agent: Vento-FullRoute-Check/1.0" not in lines:
                    record(event="unexpected_http")
                    return
                body = b"fixture controlled HTTPS result"
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
                record(event="proof", path="/proof", bytes=len(body), tls=conn.version())
        except (OSError, EOFError, UnicodeError):
            pass

def pump(a,b):
    sockets = [a,b]
    a.settimeout(None); b.settimeout(None)
    while sockets:
        ready, _, _ = select.select(sockets, [], [], 10)
        if not ready:
            return
        for src in ready:
            dst = b if src is a else a
            data = src.recv(65536)
            if data:
                dst.sendall(data)
            else:
                sockets.remove(src)
                try: dst.shutdown(socket.SHUT_WR)
                except OSError: pass

class SOCKS(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        listener = self.server.server_address[1]
        try:
            version, n = exactly(self.request, 2)
            methods = exactly(self.request, n)
            assert version == 5 and 0 in methods
            self.request.sendall(b"\x05\x00")
            ver, command, zero, kind = exactly(self.request, 4)
            assert ver == 5 and zero == 0
            if kind == 1: host = str(ipaddress.IPv4Address(exactly(self.request, 4)))
            elif kind == 4: host = str(ipaddress.IPv6Address(exactly(self.request, 16)))
            elif kind == 3: host = exactly(self.request, exactly(self.request, 1)[0]).decode("ascii").lower()
            else: return
            port = struct.unpack("!H", exactly(self.request, 2))[0]
            target = None
            if listener in (38081,38084) and command == 1:
                if (host, port) == ("10.0.2.2", 38053): target = 38053
                elif host in (HOST, ADDR) and port == 443: target = 38092
                elif listener == 38084 and (host, port) == ("1.1.1.1",38094): target = 38094
            record(event="socks", listener=listener, target=target, host=host, port=port, command=command)
            if target is None:
                self.request.sendall(b"\x05\x02\x00\x01" + bytes(6))
                return
            with socket.create_connection(("127.0.0.1", target), timeout=5) as remote:
                self.request.sendall(b"\x05\x00\x00\x01" + bytes(6))
                pump(self.request, remote)
        except (OSError, EOFError, AssertionError, UnicodeError, ValueError):
            pass

# Separate local HTTPS catalog origin, restricted by the runner to the exact
# public-shaped literal and high port; never forwards traffic.
catalog_tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
catalog_tls.load_cert_chain(cert,key)
manual_roots = set()
class Catalog(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            import uuid,base64
            self.request.settimeout(8)
            with catalog_tls.wrap_socket(self.request,server_side=True) as conn:
                data=bytearray()
                while not data.endswith(b"\r\n\r\n") and len(data)<16384:
                    data.extend(exactly(conn,1))
                lines=bytes(data).split(b"\r\n")
                method,path,_=lines[0].decode("ascii").split(" ")
                if method!="GET":return
                prefix,nonce,kind=path.strip("/").split("/")
                if prefix not in {"nested-auto","manual-default"} or str(uuid.UUID(nonce))!=nonce or kind not in {"root","plain","encoded"}:return
                if path!=f"/{prefix}/{nonce}/{kind}":return
                names={line.split(b":",1)[0].strip().lower() for line in lines[1:] if b":" in line}
                identifying=bool(names.intersection({b"x-hwid",b"x-device-os",b"x-device-model",b"x-ver-os",b"x-client",b"authorization",b"cookie"}))
                phase=0
                if prefix=="manual-default":
                    with lock:
                        if kind=="root":
                            phase=1 if nonce in manual_roots else 0
                            manual_roots.add(nonce)
                        else:
                            # Root phase is recorded separately below. Leaf paths
                            # are identical; only the second root omits the alternative.
                            phase=0
                if kind=="root":
                    extra=phase==0
                    body=(f"proxy-providers:\n  z_good:\n    type: http\n    url: /{prefix}/{nonce}/encoded\n"
                          +(f"  a_bad:\n    type: http\n    url: /{prefix}/{nonce}/plain\n" if extra else "")
                          +("proxy-groups:\n- {name: AUTO Nested Games, type: fallback, include-all-providers: true, use: [z_good]}\n" if prefix=="nested-auto" else
                           "proxy-groups:\n- {name: Manual Nested Default, type: select, use: "+("[a_bad, z_good]" if extra else "[z_good]")+", default-selected: Nested Working}\n")).encode()
                    ct="application/x-yaml"
                elif kind=="plain":
                    body=(b"socks5://10.0.2.2:38082#Nested%20Rejected\n" if prefix=="nested-auto" else
                          b"socks5://10.0.2.2:38084#Nested%20Alternative\n")
                    ct="text/plain"
                else:
                    body=base64.urlsafe_b64encode(b"socks5://10.0.2.2:38081#Nested%20Working\n").rstrip(b"=")
                    ct="text/plain"
                record(event="nested_auto_catalog" if prefix=="nested-auto" else "manual_default_catalog",nonce=nonce,kind=kind,identifying=identifying,phase=phase)
                conn.sendall((f"HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()+body)
        except (OSError, EOFError, ValueError, UnicodeError):
            pass

for port, handler in [(38094, Catalog), (38053, DNS), (38092, TLS), (38081, SOCKS), (38082, SOCKS), (38083, SOCKS), (38084, SOCKS)]:
    server = Server(("127.0.0.1", port), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
print("READY", flush=True)
threading.Event().wait()
