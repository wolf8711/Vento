"""Disposable CI emulator physical-network DNS fixture (not app code)."""
import os
import socket
import socketserver
import struct
import threading
import time

# Preserve ordinary emulator DNS validation; only our .test names are local.
with open('/etc/resolv.conf') as f:
    upstreams = [l.split()[1] for l in f if l.startswith('nameserver ')]
upstream = next((ip for ip in upstreams if ip != '127.0.0.1' and ':' not in ip), None)

def response(packet):
    if len(packet) < 17 or packet[4:6] != b'\x00\x01':
        return None
    pos = 12
    labels = []
    while pos < len(packet) and packet[pos]:
        length = packet[pos]
        if length > 63 or pos + length >= len(packet):
            return None
        labels.append(packet[pos+1:pos+length+1])
        pos += length + 1
    pos += 1
    if pos + 4 > len(packet):
        return None
    qt, qc = struct.unpack('!HH', packet[pos:pos+4])
    host = b'.'.join(labels).lower()
    if not host.endswith(b'.vento-fixture.test'):
        if upstream:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(2)
                    s.connect((upstream,53))
                    s.send(packet)
                    return s.recv(65535)
            except OSError:
                pass
        return packet[:2]+struct.pack('!HHHHH',0x8182,1,0,0,0)+packet[12:pos+4]
    label = host.split(b'.',1)[0]
    known = label in (b'probe-remote', b'probe-hold', b'probe-health')
    print('PHYSICAL_DNS', label.decode('ascii'), qt, 'HOLD' if label==b'probe-hold' else 'ANSWER',flush=True)
    if label == b'probe-hold':
        time.sleep(4)
    answer = b''
    if known and qt == 1 and qc == 1:
        answer = b'\xc0\x0c'+struct.pack('!HHIH',1,1,0,4)+socket.inet_aton('10.0.2.2')
    flags = 0x8180 if known else 0x8183
    return packet[:2]+struct.pack('!HHHHH',flags,1,int(bool(answer)),0,0)+packet[12:pos+4]+answer

class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        r = response(packet)
        if r:
            sock.sendto(r,self.client_address)

class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(6)
        def read(n):
            data=b''
            while len(data)<n:
                part=self.request.recv(n-len(data))
                if not part: raise EOFError
                data += part
            return data
        try:
            r=response(read(struct.unpack('!H',read(2))[0]))
            if r: self.request.sendall(struct.pack('!H',len(r))+r)
        except (OSError, EOFError):
            pass

class U(socketserver.ThreadingUDPServer):
    daemon_threads=True
class T(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True

if __name__ == '__main__':
    assert os.environ.get('GITHUB_ACTIONS') == 'true'
    with U(('127.0.0.1',53),UDP) as u, T(('127.0.0.1',53),TCP) as t:
        threading.Thread(target=t.serve_forever,daemon=True).start()
        print('PHYSICAL_DNS_READY',flush=True)
        u.serve_forever()
