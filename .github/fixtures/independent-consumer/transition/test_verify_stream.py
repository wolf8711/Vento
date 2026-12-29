import copy
import unittest
from verify_stream import verify

class OracleTests(unittest.TestCase):
    def setUp(self):
        self.plan=[dict(nonce=f'{i:032x}',session='s',family=4,origin=origin) for i,origin in enumerate(('DIRECT','DIRECT','NONE'))]
        self.consumer=[dict(**x,status='IO_FAILED' if x['origin']=='NONE' else 'OK',attempted=True) for x in self.plan]
        base=dict(connection=1,leaf='DIRECT',family=4)
        self.host=[dict(base,event='stream-accept')]
        for i,x in enumerate(self.plan[:2]):
            self.host.extend([dict(base,event='stream-frame',index=i,size=33),dict(base,event='stream-nonce',index=i,nonce=x['nonce'])])
        self.host.append(dict(base,event='stream-close'))
    def test_exact(self):self.assertEqual(verify(self.plan,self.consumer,self.host),(2,1,1))
    def test_blocked_payload(self):
        base=dict(connection=1,leaf='DIRECT',family=4,index=2)
        self.host[-1:-1]=[dict(base,event='stream-frame',size=33),dict(base,event='stream-nonce',nonce=self.plan[2]['nonce'])]
        with self.assertRaises(AssertionError):verify(self.plan,self.consumer,self.host)
    def test_extra_accept(self):
        base=dict(connection=2,leaf='DIRECT',family=4)
        self.host.extend([dict(base,event='stream-accept'),dict(base,event='stream-close')])
        with self.assertRaises(AssertionError):verify(self.plan,self.consumer,self.host)
    def test_partial_bytes(self):
        self.host.insert(-1,dict(connection=1,leaf='DIRECT',family=4,event='stream-incomplete',size=5,index=2))
        with self.assertRaises(AssertionError):verify(self.plan,self.consumer,self.host)
    def test_missing_attempt(self):
        self.consumer[2]['attempted']=False
        with self.assertRaises(AssertionError):verify(self.plan,self.consumer,self.host)
    def test_reconnect(self):
        self.host[3:3]=[dict(connection=1,leaf='DIRECT',family=4,event='stream-close'),dict(connection=2,leaf='DIRECT',family=4,event='stream-accept')]
        for e in self.host[5:]:e['connection']=2
        for e in self.host[5:7]:e['index']=0
        with self.assertRaises(AssertionError):verify(self.plan,self.consumer,self.host)
    def test_missing_close(self):
        self.host.pop()
        with self.assertRaises(AssertionError):verify(self.plan,self.consumer,self.host)

if __name__=='__main__':unittest.main()
