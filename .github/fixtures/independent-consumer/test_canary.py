import json,socket,tempfile,unittest,uuid
from pathlib import Path
from canary_host import start_origins, nonce_echo, dns_echo, OFFSETS, LEAFS

def query(n):
    return bytes.fromhex(n[:4])+b"\x01\x00\x00\x01"+b"\x00"*6+b"\x20"+n.encode()+b"\x06canary\x07invalid\x00\x00\x01\x00\x01"

class OracleTest(unittest.TestCase):
    def test_isolated_origins(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"events"
            servers=start_origins(f)
            expected=set()
            try:
                for family,addr in [(socket.AF_INET,"127.0.0.1"),(socket.AF_INET6,"::1")]:
                    version=4 if family==socket.AF_INET else 6
                    for leaf,offset in OFFSETS.items():
                        for kind,base in [("TCP",38101),("UDP",38102),("DNS",38103)]:
                            nonce=uuid.uuid4().hex; expected.add((version,leaf,kind,nonce))
                            with socket.socket(family,socket.SOCK_STREAM if kind=="TCP" else socket.SOCK_DGRAM) as s:
                                s.settimeout(2)
                                s.connect((addr,base+offset))
                                if kind=="DNS":
                                    s.sendall(query(nonce))
                                    res=s.recv(512)
                                    self.assertEqual(res[-4:],bytes([192,0,2,LEAFS[leaf]]))
                                else:
                                    s.sendall(nonce.encode()+b"\n")
                                    self.assertEqual(s.recv(512),(leaf+":"+nonce+"\n").encode())
                # A payload-free TCP connect and invalid raw datagram must be
                # independently visible even when no valid nonce arrived.
                with socket.create_connection(("127.0.0.1",38101),timeout=2): pass
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                    s.sendto(b"not-a-dns-packet",("127.0.0.1",38103))
            finally:
                for s in servers: s.shutdown();s.server_close()
            records=[json.loads(line) for line in f.read_text().splitlines()]
            actual=[(r["family"],r["leaf"],r["type"],r["nonce"]) for r in records if r["event"]=="nonce"]
            self.assertEqual(set(actual),expected); self.assertEqual(len(actual),18)
            self.assertEqual(sum(r["event"]=="tcp-accept" for r in records),7)
            self.assertEqual(sum(r["event"]=="datagram" for r in records),13)
    def test_rejects_bad_nonce_and_dns(self):
        for v in [b"",b"z"*32+b"\n",b"a"*32+b"\nextra"]:
            with self.assertRaises(ValueError): nonce_echo(v,"A")
        valid=query("ab"*16)
        for v in [valid[:-1],b"\x00\x00"+valid[2:],valid[:45]+b"\x06notary"+valid[52:],valid+b"x"]:
            with self.assertRaises(ValueError): dns_echo(v,"A")

if __name__=="__main__": unittest.main()
