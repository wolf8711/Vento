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

def associate(control,leaf,is_up,reply_host=HOST,TTL=15,trace=None):
    """One association follows one accepted TCP fixture control socket.
    UDP client is pinned to the first loopback sender, bounded time and payload.
    Reject noncanary destination before opening backend socket. No direct route.
    """
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as ingress:
        ingress.bind(('127.0.0.1',0))
        port=ingress.getsockname()[1]
        def emit(stage, **fields):
            if trace is not None: trace(event='udp-relay-trace',leaf=leaf,relay_port=port,stage=stage,**fields)
        control.sendall(b'\x05\x00\x00\x01'+socket.inet_aton(reply_host)+struct.pack('!H',port))
        emit('bound')
        client=None
        expiry=time.monotonic()+TTL
        while time.monotonic()<expiry:
            if not is_up(leaf):
                emit('peer-down');return
            readable,_,_=select.select([control,ingress],[],[],.2)
            if control in readable:
                # The original behavior closes the association here. Peek only
                # to distinguish EOF/reset from unexpected data; never log it.
                try:
                    pending=control.recv(1,socket.MSG_PEEK)
                    emit('control-readable',reason='unexpected-data' if pending else 'eof')
                except OSError as e:
                    emit('control-readable',reason=type(e).__name__)
                return
            if ingress not in readable: continue
            data,addr=ingress.recvfrom(1024)
            emit('ingress',sender_port=addr[1],size=len(data))
            if addr[0]!='127.0.0.1' or (client is not None and addr!=client):
                emit('sender-rejected');continue
            try:
                host,dst,payload=decode_datagram(data)
                target=backend(leaf,host,dst,True)
                if len(payload) not in (33,65):
                    emit('size-rejected',target_port=dst,size=len(payload));continue
            except ValueError:
                emit('destination-rejected');continue
            emit('accepted',target_port=dst,size=len(payload))
            if not is_up(leaf):return
            client=addr
            # A connected backend socket excludes responses from unrelated origins.
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as peer:
                peer.settimeout(.75);peer.connect(target);peer.send(payload)
                emit('backend-sent',target_port=dst)
                try: response=peer.recv(512)
                except OSError as e:
                    emit('backend-receive-error',target_port=dst,error=type(e).__name__);continue
            if is_up(leaf) and time.monotonic()<expiry:
                emit('backend-received',target_port=dst,size=len(response))
                ingress.sendto(udp_header(host,dst)+response,client)
                emit('returned',target_port=dst)
        emit('expired')
