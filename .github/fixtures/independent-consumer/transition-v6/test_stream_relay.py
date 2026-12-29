"""Host-side test of newly authorized local stream port; no Android claim."""
import json,socket,subprocess,tempfile,time,unittest,uuid
from pathlib import Path

def readn(sock,n):
    out=b''
    while len(out)<n:
        data=sock.recv(n-len(out))
        if not data:raise EOFError()
        out+=data
    return out

def connect(port,host,dst):
    s=socket.create_connection(('127.0.0.1',port),timeout=2)
    s.sendall(b'\x05\x01\x00');assert readn(s,2)==b'\x05\x00'
    s.sendall(b'\x05\x01\x00'+(b'\x04'+socket.inet_pton(socket.AF_INET6,host) if ':' in host else b'\x01'+socket.inet_aton(host))+dst.to_bytes(2,'big'))
    return s,readn(s,10)

class StreamRelay(unittest.TestCase):
    def test_exact_stream_and_withdrawal(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);cert=p/'cert.pem';key=p/'key.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=10.0.2.2','-keyout',str(key),'-out',str(cert)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
            with (p/'host.log').open('w+') as log:
                ctl=subprocess.Popen(['python','-u',str(Path(__file__).with_name('generated-stream-host.py')),str(p/'peers'),str(cert),str(key),str(p/'ordinary'),str(p/'streams')],stdout=log,stderr=log)
                try:
                    for i in range(50):
                        log.seek(0)
                        if 'READY' in log.read():break
                        self.assertIsNone(ctl.poll());time.sleep(.1)
                    else:self.fail('generated host startup')
                    planned={}
                    for leaf,port in [('A',38081),('B',38082)]:
                        for wrongHost,wrongPort in [('10.0.2.2',38114),('10.0.2.2',38104),('fec0::3',38104),('fec0::2',38114)]:
                            bad,reply=connect(port,wrongHost,wrongPort)
                            with bad:self.assertEqual(reply[1],5)
                        s,reply=connect(port,'fec0::2',38104)
                        with s:
                            self.assertEqual(reply[1],0)
                            for i in range(2):
                                nonce=uuid.uuid4().hex;planned[nonce]=leaf
                                s.sendall(nonce.encode()+b'\n');self.assertEqual(readn(s,35),(leaf+':'+nonce+'\n').encode())
                            with socket.create_connection(('127.0.0.1',38089),timeout=2) as control:
                                control.sendall(f'GET /{leaf}/off HTTP/1.1\r\nHost: fixture\r\n\r\n'.encode());self.assertIn(b'200 OK',control.recv(200))
                            try:
                                s.sendall(uuid.uuid4().hex.encode()+b'\n');self.assertEqual(s.recv(128),b'')
                            except (BrokenPipeError,ConnectionResetError):pass
                    for i in range(30):
                        rows=[json.loads(line) for line in (p/'streams').read_text().splitlines()]
                        if sum(r['event']=='stream-close' for r in rows)==2:break
                        time.sleep(.05)
                    self.assertEqual({r['nonce']:r['leaf'] for r in rows if r['event']=='stream-nonce'},planned)
                    self.assertEqual(sum(r['event']=='stream-accept' for r in rows),2)
                    self.assertEqual(sum(r['event']=='stream-close' for r in rows),2)
                    self.assertEqual(len(rows),12)
                    self.assertTrue(all(r['family']==6 for r in rows))
                finally:ctl.terminate();ctl.wait(timeout=5)
if __name__=='__main__':unittest.main()
