import json
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from stream_canary import start_streams, BASE_PORT
import stream_canary

class StreamTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.events=Path(cls.tmp.name)/'events.jsonl'
        cls.servers=start_streams(cls.events)
    @classmethod
    def tearDownClass(cls):
        threads=[threading.Thread(target=x.shutdown) for x in cls.servers]
        for t in threads:t.start()
        for t in threads:t.join()
        for x in cls.servers:x.server_close()
        cls.tmp.cleanup()
    def rows(self):
        return [json.loads(x) for x in self.events.read_text().splitlines()]
    def await_event(self, pred):
        expiry=time.monotonic()+2
        while time.monotonic()<expiry:
            result=[x for x in self.rows() if pred(x)]
            if result:return result
            time.sleep(.01)
        self.fail('missing independently logged event')
    def test_host_deadline_has_explicit_reason(self):
        previous=stream_canary.DEADLINE;stream_canary.DEADLINE=.2
        try:
            with socket.create_connection(('127.0.0.1',BASE_PORT),timeout=2) as s:
                self.assertEqual(s.recv(128),b'')
            rows=self.await_event(lambda x:x['event']=='stream-close' and x.get('reason')=='deadline')
            self.assertGreaterEqual(rows[-1]['lifetime_ms'],190)
        finally:stream_canary.DEADLINE=previous
    def test_existing_socket_repeated_ipv4_and_ipv6_all_origins(self):
        for family,host in [(4,'127.0.0.1'),(6,'::1')]:
            for offset,leaf in [(0,'DIRECT'),(10,'A'),(20,'B')]:
                with self.subTest(family=family,leaf=leaf):
                    nonces=[f'{family*100+offset+i:032x}' for i in (0,1)]
                    with socket.create_connection((host,BASE_PORT+offset),timeout=2) as s:
                        with s.makefile('rb') as r:
                            for n in nonces:
                                s.sendall(n.encode()+b'\n')
                                self.assertEqual(r.readline(),f'{leaf}:{n}\n'.encode())
                    rows=[x for x in self.rows() if x.get('nonce') in nonces]
                    self.assertEqual([(x['index'],x['nonce']) for x in rows],list(enumerate(nonces)))
                    self.assertEqual(len({x['connection'] for x in rows}),1)
                    self.assertTrue(all(x['leaf']==leaf and x['family']==family for x in rows))
    def test_partial_frame_is_not_hidden(self):
        with socket.create_connection(('127.0.0.1',BASE_PORT),timeout=2) as s:
            s.sendall(b'x'*9)
        observed=self.await_event(lambda x:x['event']=='stream-incomplete' and x['size']==9)
        self.assertEqual(observed[-1]['leaf'],'DIRECT')
    def test_invalid_frame_is_not_hidden(self):
        with socket.create_connection(('::1',BASE_PORT),timeout=2) as s:
            s.sendall(b'X'*33)
            self.assertEqual(s.recv(128),b'')
        observed=self.await_event(lambda x:x['event']=='stream-invalid' and x['family']==6)
        self.assertEqual(observed[-1]['leaf'],'DIRECT')

if __name__=='__main__': unittest.main()
