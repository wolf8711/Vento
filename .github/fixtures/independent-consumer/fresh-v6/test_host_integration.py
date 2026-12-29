import json,os,socket,subprocess,tempfile,time,unittest,uuid
from pathlib import Path
from canary_relay import HOST,udp_header
V6='fec0::2'

def readn(sock,n):
    out=b''
    while len(out)<n:
        data=sock.recv(n-len(out))
        if not data:raise EOFError()
        out+=data
    return out

def handshake(port,cmd,host,dst):
    s=socket.create_connection(('127.0.0.1',port),timeout=2)
    s.sendall(b'\x05\x01\x00');assert readn(s,2)==b'\x05\x00'
    family=socket.AF_INET6 if ':' in host else socket.AF_INET
    s.sendall(bytes([5,cmd,0,4 if family==socket.AF_INET6 else 1])+socket.inet_pton(family,host)+dst.to_bytes(2,'big'))
    return s,readn(s,10)

class HostIntegration(unittest.TestCase):
    def test_isolated_peer_routes(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);events=p/'events';cert=p/'cert.pem';key=p/'key.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=10.0.2.2','-keyout',str(key),'-out',str(cert)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
            with (p/'host.log').open('w+') as log:
                ctl=subprocess.Popen(['python','-u',str(Path(__file__).with_name('native-group-tun-host.py')),str(p/'tls'),str(cert),str(key),str(events)],stdout=log,stderr=log)
                try:
                    for _ in range(50):
                        log.seek(0)
                        if 'READY' in log.read():break
                        self.assertIsNone(ctl.poll());time.sleep(.1)
                    else:self.fail('host startup')
                    # exact authorized TCP destinations through both peers
                    expected=set()
                    for leaf,port in [('A',38081),('B',38082)]:
                        s,reply=handshake(port,1,V6,38101)
                        with s:
                            self.assertEqual(reply[:4],b'\x05\x00\x00\x01')
                            nonce=uuid.uuid4().hex;expected.add((leaf,'TCP',nonce))
                            s.sendall(nonce.encode()+b'\n');self.assertEqual(readn(s,35),(leaf+':'+nonce+'\n').encode())
                        s,reply=handshake(port,3,'::' if leaf=='A' else '0.0.0.0',0)
                        with s, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
                            self.assertEqual(reply[:8],b'\x05\x00\x00\x01'+socket.inet_aton(HOST))
                            udp.settimeout(2);udp.connect(('127.0.0.1',int.from_bytes(reply[8:],'big')))
                            nonce=uuid.uuid4().hex;expected.add((leaf,'UDP',nonce));udp.send(udp_header(V6,38102)+nonce.encode()+b'\n')
                            self.assertEqual(udp.recv(512),udp_header(V6,38102)+(leaf+':'+nonce+'\n').encode())
                        for hint,hint_port in [('::2',0),('::1',38102),('::',38102),(HOST,0)]:
                            s,reply=handshake(port,3,hint,hint_port)
                            with s:self.assertEqual(reply[1],5)
                        s,reply=handshake(port,1,V6,53)
                        with s:self.assertEqual(reply[1],5)
                        for bad in (HOST,"fec0::3","::ffff:10.0.2.2"):
                            s,reply=handshake(port,1,bad,38101)
                            with s:self.assertEqual(reply[1],5)
                    rows=[json.loads(line) for line in events.read_text().splitlines()]
                    self.assertEqual(len(rows),8)
                    self.assertEqual({(r['leaf'],r['type'],r['nonce']) for r in rows if r['event']=='nonce'},expected)
                    self.assertFalse(any(r['leaf']=='DIRECT' for r in rows))
                    self.assertTrue(all(r['family']==6 for r in rows))
                    trace=[json.loads(line) for line in (p/'tls').read_text().splitlines()]
                    for leaf in ['A','B']:
                        stages=[r['stage'] for r in trace if r['event']=='udp-relay-trace' and r['leaf']==leaf]
                        self.assertEqual(stages[:6],['bound','ingress','accepted','backend-sent','backend-received','returned'])
                finally:ctl.terminate();ctl.wait(timeout=5)
if __name__=='__main__':unittest.main()
