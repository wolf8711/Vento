"""Isolated SOCKS5 fixture helper; forwards only three reserved canary ports.
Never usable as a general network proxy. IPv4 only in this test stage.
"""
import select
import socket
import struct
import time

HOST = '10.0.2.2'
BASE = {'TCP': 38101, 'UDP': 38102, 'DNS': 38103}
OFFSETS = {'A': 10, 'B': 20}

def backend(leaf, host, port, udp):
    if leaf not in OFFSETS or host != HOST:
        raise ValueError('not an isolated canary')
    if port not in ((BASE['UDP'],BASE['DNS']) if udp else (BASE['TCP'],)):
        raise ValueError('not an isolated port')
    return '127.0.0.1', port+OFFSETS[leaf]

def udp_header(host,port):
    return b'\x00\x00\x00\x01'+socket.inet_aton(host)+struct.pack('!H',port)

def decode_datagram(data):
    # No fragments, domains, IPv6 or wildcard destinations accepted.
    if len(data)<11 or data[:4]!=b'\x00\x00\x00\x01':
        raise ValueError('bad SOCKS UDP datagram')
    return socket.inet_ntoa(data[4:8]),struct.unpack('!H',data[8:10])[0],data[10:]

def associate(control,leaf,is_up,reply_host=HOST,TTL=15):
    """One association follows one accepted TCP fixture control socket.
    UDP client is pinned to the first loopback sender, bounded time and payload.
    Reject noncanary destination before opening backend socket. No direct route.
    """
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as ingress:
        ingress.bind(('127.0.0.1',0))
        port=ingress.getsockname()[1]
        control.sendall(b'\x05\x00\x00\x01'+socket.inet_aton(reply_host)+struct.pack('!H',port))
        client=None
        expiry=time.monotonic()+TTL
        while time.monotonic()<expiry:
            if not is_up(leaf): return
            readable,_,_=select.select([control,ingress],[],[],.2)
            if control in readable:
                return # EOF or unexpected TCP data; association is dead.
            if ingress not in readable: continue
            data,addr=ingress.recvfrom(1024)
            if addr[0]!='127.0.0.1' or (client is not None and addr!=client):continue
            try:
                host,dst,payload=decode_datagram(data)
                target=backend(leaf,host,dst,True)
                if len(payload) not in (33,65):continue
            except ValueError:continue
            if not is_up(leaf):return
            client=addr
            # A connected backend socket excludes responses from unrelated origins.
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as peer:
                peer.settimeout(.75);peer.connect(target);peer.send(payload)
                try: response=peer.recv(512)
                except OSError:continue
            if is_up(leaf) and time.monotonic()<expiry:
                ingress.sendto(udp_header(host,dst)+response,client)
