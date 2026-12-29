"""Loopback-only canary origins; never forward to the Internet.

The isolated emulator uses the host alias for the DIRECT ports. A later
relay must explicitly map the same requested ports to A/B backend ports.
The independent logs are the oracle, not the consumer program's status.
"""
import json
import re
import socket
import socketserver
import struct
import threading
import time

NONCE = re.compile(rb"[0-9a-f]{32}")
LEAFS = {"DIRECT": 10, "A": 11, "B": 12}
OFFSETS = {"DIRECT": 0, "A": 10, "B": 20}
LOCK = threading.Lock()

def log(event_file, **record):
    with LOCK, open(event_file, "a", encoding="utf-8") as out:
        out.write(json.dumps({**record, "time_ns": time.time_ns()}) + "\n")

def nonce_echo(packet, leaf):
    if len(packet) != 33 or not packet.endswith(b"\n") or not NONCE.fullmatch(packet[:-1]):
        raise ValueError("invalid canary payload")
    nonce = packet[:-1]
    return nonce.decode(), leaf.encode() + b":" + nonce + b"\n"

def dns_echo(packet, leaf):
    if len(packet) != 65: # header 12 + nonce label 33 + canary 7 + invalid 8 + root 1 + QTYPE/QCLASS 4
        raise ValueError("invalid DNS length")
    nonce = packet[13:45]
    if (packet[12] != 32 or not NONCE.fullmatch(nonce)
        or packet[45:] != b"\x06canary\x07invalid\x00\x00\x01\x00\x01"
        or packet[2:12] != b"\x01\x00\x00\x01" + b"\x00"*6
        or packet[:2] != bytes.fromhex(nonce[:4].decode())):
        raise ValueError("invalid DNS query")
    header = packet[:2] + b"\x81\x80\x00\x01\x00\x01" + b"\x00"*4
    answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04" + bytes((192,0,2,LEAFS[leaf]))
    return nonce.decode(), header + packet[12:] + answer

class Tcp(socketserver.BaseRequestHandler):
    def handle(self):
        srv = self.server
        log(srv.event_file, event="tcp-accept", leaf=srv.leaf, family=srv.family)
        self.request.settimeout(2)
        try:
            packet = b""
            while len(packet) < 33 and not packet.endswith(b"\n"):
                data = self.request.recv(33-len(packet))
                if not data:
                    return
                packet += data
            nonce, response = nonce_echo(packet,srv.leaf)
            log(srv.event_file,event="nonce",type="TCP",leaf=srv.leaf,family=srv.family,nonce=nonce)
            self.request.sendall(response)
        except (OSError,ValueError):
            return

class Datagram(socketserver.BaseRequestHandler):
    def handle(self):
        srv = self.server
        packet,sock = self.request
        # Even rejected or truncated packets must be counted as arrivals.
        log(srv.event_file,event="datagram",type=srv.kind,leaf=srv.leaf,family=srv.family)
        try:
            nonce,response = (dns_echo if srv.kind=="DNS" else nonce_echo)(packet,srv.leaf)
            log(srv.event_file,event="nonce",type=srv.kind,leaf=srv.leaf,family=srv.family,nonce=nonce)
            sock.sendto(response,self.client_address)
        except (OSError,ValueError):
            return

class Tcp4(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
class Udp4(socketserver.ThreadingUDPServer):
    allow_reuse_address=True
    daemon_threads=True
class Tcp6(Tcp4):
    address_family=socket.AF_INET6
class Udp6(Udp4):
    address_family=socket.AF_INET6

def start_origins(event_file):
    servers=[]
    try:
        for family,bind,tcp,udp in [(4,"127.0.0.1",Tcp4,Udp4),(6,"::1",Tcp6,Udp6)]:
            for leaf,offset in OFFSETS.items():
                for kind,base,cls,handler in [("TCP",38101,tcp,Tcp),("UDP",38102,udp,Datagram),("DNS",38103,udp,Datagram)]:
                    srv=cls((bind,base+offset),handler)
                    srv.event_file,srv.leaf,srv.family,srv.kind=event_file,leaf,family,kind
                    servers.append(srv)
        for srv in servers:
            threading.Thread(target=srv.serve_forever,daemon=True).start()
        return servers
    except BaseException:
        for srv in servers:
            srv.server_close()
        raise

if __name__=="__main__":
    import sys
    sockets=start_origins(sys.argv[1])
    print("CANARY_ORIGINS_READY",flush=True)
    try: threading.Event().wait()
    finally:
        for srv in sockets:
            srv.shutdown()
            srv.server_close()
