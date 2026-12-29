"""Actual local TLS over the test SOCKS relay; no public network."""
import json, os, socket, ssl, subprocess, sys, tempfile, time, unittest
from pathlib import Path
HERE=Path(__file__).resolve().parent
BASE=HERE.parent if (HERE.parent/"canary_host.py").exists() else HERE.parent.parent/"independent-consumer"
class TestHealth(unittest.TestCase):
    def test_exact_tls_head_only(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d); cert=d/"cert.pem"; key=d/"key.pem"; peers=d/"peers.jsonl"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                "-subj","/CN=10.0.2.2","-addext","subjectAltName=IP:10.0.2.2","-addext","basicConstraints=critical,CA:TRUE",
                "-keyout",str(key),"-out",str(cert)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
            env=os.environ.copy();env["PYTHONPATH"]=str(BASE)+":"+str(BASE/"staged")
            host=subprocess.Popen([sys.executable,"-u",str(HERE/"https-host.py"),str(peers),str(cert),str(key),str(d/"events.jsonl")],
                env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
            def conn(port,target="10.0.2.2",target_port=38090):
                s=socket.create_connection(("127.0.0.1",port),timeout=3)
                s.sendall(b"\x05\x01\x00");assert s.recv(2)==b"\x05\x00"
                s.sendall(b"\x05\x01\x00\x01"+socket.inet_aton(target)+target_port.to_bytes(2,"big"))
                res=s.recv(10)
                return s,res[1]
            def request(port,path="/health",method="HEAD",host_header="10.0.2.2:38090"):
                s,status=conn(port);self.assertEqual(status,0)
                ctx=ssl.create_default_context(cafile=str(cert))
                with ctx.wrap_socket(s,server_hostname="10.0.2.2") as t:
                    t.sendall(f"{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n".encode())
                    return t.recv(4096)
            try:
                self.assertEqual(host.stdout.readline().strip(),"READY")
                for port in (38081,38082):
                    self.assertTrue(request(port).startswith(b"HTTP/1.1 204"))
                self.assertEqual(request(38081,path="/other"),b"")
                self.assertEqual(request(38082,method="GET"),b"")
                self.assertEqual(request(38081,host_header="example.invalid"),b"")
                s,code=conn(38081,"192.0.2.1");s.close();self.assertNotEqual(code,0)
                s,code=conn(38081,target_port=38099);s.close();self.assertNotEqual(code,0)
                s,code=conn(38081);self.assertEqual(code,0)
                with s,self.assertRaises(ssl.SSLCertVerificationError):
                    ssl.create_default_context().wrap_socket(s,server_hostname="10.0.2.2")
                s,code=conn(38081);self.assertEqual(code,0)
                with s,self.assertRaises(ssl.SSLCertVerificationError):
                    ssl.create_default_context(cafile=str(cert)).wrap_socket(s,server_hostname="wrong.invalid")
                deadline=time.monotonic()+2
                while time.monotonic()<deadline:
                    rows=[json.loads(line) for line in peers.read_text().splitlines()]
                    if sum(x["event"]=="health-aborted" for x in rows)>=2:break
                    time.sleep(.02)
                self.assertEqual([x["leaf"] for x in rows if x["event"]=="health-tls"],["A","B"])
                self.assertEqual(sum(r["event"]=="health-rejected" for r in rows),3)
                self.assertEqual(sum(r["event"]=="health-aborted" for r in rows),2)
            finally:
                host.terminate();host.wait(timeout=5)
                host.stdout.close()
if __name__=="__main__":unittest.main()
