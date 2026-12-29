import json,socket,tempfile,threading,unittest,uuid
from pathlib import Path
from canary_relay import associate,backend,udp_header,decode_datagram
HOST='fec0::2'
from canary_host import start_origins

class RelayTest(unittest.TestCase):
    def test_exact_tcp_mapping_and_refusals(self):
        self.assertEqual(backend('A',HOST,38101,False),('::1',38111))
        self.assertEqual(backend('B',HOST,38101,False),('::1',38121))
        for args in [('DIRECT',HOST,38101,False),('A','127.0.0.1',38101,False),('A','fec0::3',38101,False),('A','::ffff:10.0.2.2',38101,False),('A',HOST,53,True),('A',HOST,38101,True),('A',HOST,38102,False)]:
            with self.assertRaises(ValueError):backend(*args)
        for data in [b'',b'\x00\x00\x01\x01'+b'\x00'*7,b'\x00\x00\x00\x01'+b'\x00'*20]:
            with self.assertRaises(ValueError):decode_datagram(data)
    def test_udp_origins_and_refusals(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'events';servers=start_origins(f);expected=set()
            try:
                for leaf in ['A','B']:
                    left,right=socket.socketpair();up={leaf:True}
                    t=threading.Thread(target=associate,args=(right,leaf,up.get,'127.0.0.1',4));t.start()
                    try:
                        addr=left.recv(10);self.assertEqual(addr[:8],b'\x05\x00\x00\x01'+socket.inet_aton('127.0.0.1'))
                        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                            s.connect(('127.0.0.1',int.from_bytes(addr[8:10],'big')));s.settimeout(.2)
                            n=uuid.uuid4().hex;expected.add((leaf,'UDP',n))
                            s.send(udp_header(HOST,38102)+n.encode()+b'\n')
                            self.assertEqual(s.recv(512),udp_header(HOST,38102)+leaf.encode()+b':'+n.encode()+b'\n')
                            n=uuid.uuid4().hex;expected.add((leaf,'DNS',n))
                            q=bytes.fromhex(n[:4])+b'\x01\x00\x00\x01'+b'\x00'*6+b'\x20'+n.encode()+b'\x06canary\x07invalid\x00\x00\x01\x00\x01'
                            s.send(udp_header(HOST,38103)+q)
                            header=udp_header(HOST,38103);reply=s.recv(512);self.assertTrue(reply.startswith(header));self.assertEqual(reply[-1],11 if leaf=='A' else 12)
                            s.send(udp_header(HOST,53)+n.encode()+b'\n')
                            with self.assertRaises(TimeoutError):s.recv(512)
                            up[leaf]=False;s.send(udp_header(HOST,38102)+uuid.uuid4().hex.encode()+b'\n')
                            with self.assertRaises((TimeoutError,ConnectionRefusedError)):s.recv(512)
                    finally:
                        left.close();t.join(5);right.close();self.assertFalse(t.is_alive())
                rows=[json.loads(line) for line in f.read_text().splitlines()]
                self.assertEqual(len(rows),8)
                self.assertEqual({(r['leaf'],r['type'],r['nonce']) for r in rows if r['event']=='nonce'},expected)
                self.assertEqual(sum(r['event']=='datagram' for r in rows),4)
                self.assertTrue(all(r['family']==6 for r in rows))
            finally:
                for server in servers:server.shutdown();server.server_close()
if __name__=='__main__':unittest.main()
