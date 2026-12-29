import importlib.util
from pathlib import Path
import unittest
spec=importlib.util.spec_from_file_location('transitioncheck',Path(__file__).with_name('verify-transition.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class TransitionOracle(unittest.TestCase):
    def setUp(self):
        token='f'*32;uid='10001';pid='42'
        self.packages='package:com.vento.vpn uid:10000\npackage:com.vento.fixture.consumer uid:10001\npackage:com.vento.fixture.admin uid:10002\n'
        self.log=[f'STREAM_READY token={token} uid={uid} pid={pid}'];self.host=[];self.peers=[]
        read='LOCKDOWN_POLICY mode=READ owner=true vpn=com.vento.vpn lockdown=true allowlist=0'
        pre={'locked-before':['LOCKDOWN_POLICY mode=ON owner=true vpn=com.vento.vpn lockdown=true allowlist=0'], 'active-a-open':[read,'LOCKDOWN_SERVICE_CONFIRMED',read,'GROUP_SELECTION_READY phase=active-a member=vento-member-0'], 'failed-a':['GROUP_TCP_RECOVERED','GROUP_SELECTION_READY phase=active-b member=vento-member-1'],'park-old-b':['LOCKDOWN_TUN_PARKED','LOCKDOWN_PARK_SERVICE always=false locked=false',read],'after-open':[read,'LOCKDOWN_PARK_OBSERVED','LOCKDOWN_PARK_CONFIRMED','LOCKDOWN_POLICY mode=OFF owner=true vpn=NONE lockdown=false']}
        sessions={}
        for i,(phase,s,op,leaf) in enumerate(m.STEPS):
            self.log+=pre.get(phase,[])
            n=f'{i:032x}'
            self.log.append(f'STREAM_PLAN token={token} phase={phase} session={s} op={op} nonce={n} family=6 origin={leaf}')
            status='OK' if leaf!='NONE' else 'IO_FAILED';stage='complete' if status=='OK' else 'write'
            if leaf!='NONE':
                if s not in sessions:
                    conn=len(sessions)+1;sessions[s]=[conn,0,leaf];self.host.append(dict(event='stream-accept',connection=conn,family=6,leaf=leaf))
                conn,index,_=sessions[s];sessions[s][1]+=1
                self.host.extend([dict(event='stream-frame',connection=conn,family=6,leaf=leaf,index=index,size=33),dict(event='stream-nonce',connection=conn,family=6,leaf=leaf,index=index,nonce=n)])
            port=30000+sessions.get(s,[0])[0]
            source='fec0::123' if leaf=='DIRECT' else 'fdfe:dcba:9876::1'
            row=f'token={token} session={s} nonce={n} family=6 uid={uid} pid={pid} op={op} attempted=true status={status} origin={leaf} stage={stage} source={source} port={port}'
            self.log.append(f'STREAM_COMMAND_RECEIVED token={token} op={op} session={s} nonce={n} uid={uid} pid={pid}')
            self.log.extend(['STREAM_RESULT '+row,'STREAM_OBSERVED phase='+phase+' '+row])
        for conn,index,leaf in sessions.values():self.host.append(dict(event='stream-close',connection=conn,family=6,leaf=leaf,reason='deadline' if conn==1 else 'eof',lifetime_ms=45000 if conn==1 else 1000))
        for i in range(6):
            n=f'{100+i:032x}';leaf='A' if i<3 else 'B'
            self.log.extend([f'GROUP_PROBE_PREPAYLOAD mode=FAILOVER phase=x nonce={n}',f'GROUP_TUN_TLS mode=FAILOVER phase=x leaf={leaf} nonce={n} done=true',f'GROUP_LEAF_TERMINAL mode=FAILOVER phase=x nonce={n} host={leaf} leaf={leaf} accepted=true'])
            self.peers.append(dict(event='tls',leaf=leaf,nonce=n))
        self.peers.extend([dict(event='ipv6-stream-relay',leaf=leaf,requested='fec0::2',port=38104,backend=['::1',38114 if leaf=='A' else 38124,0,0]) for leaf in ('A','B')])
        for session in {x[1] for x in m.STEPS}:self.log.append(f'STREAM_LOCAL_CLOSE token={token} session={session} uid={uid} pid={pid} closed=true')
        self.log.extend([f'STREAM_FINISHED token={token} count={len(m.STEPS)} ok=true',f'STREAM_CONTROLLER_FINISHED token={token} count={len(m.STEPS)}','STREAM_FIXTURE_PASS'])
    def run_check(self):return m.check('\n'.join(self.log),self.host,self.peers,self.packages)
    def test_exact_complete(self):self.assertEqual(self.run_check(),(8,8,4))
    def test_wrong_tun_address(self):
        self.log=[x.replace('source=fdfe:dcba:9876::1','source=fec0::123') for x in self.log]
        with self.assertRaises(AssertionError):self.run_check()
    def test_no_ipv6_relay(self):
        self.peers=[x for x in self.peers if x['event']!='ipv6-stream-relay']
        with self.assertRaises(AssertionError):self.run_check()
    def test_missing_command_receipt(self):
        self.log.remove(next(x for x in self.log if x.startswith('STREAM_COMMAND_RECEIVED ')))
        with self.assertRaises(AssertionError):self.run_check()
    def test_duplicate_command_receipt(self):
        self.log.append(next(x for x in self.log if x.startswith('STREAM_COMMAND_RECEIVED ')))
        with self.assertRaises(AssertionError):self.run_check()
    def test_actual_blocked_payload(self):
        # Android 13 observation: read timeout cannot prove no transmission.
        self.host.extend([dict(event='stream-frame',connection=1,family=6,leaf='DIRECT',index=2,size=33),
                          dict(event='stream-nonce',connection=1,family=6,leaf='DIRECT',index=2,nonce=f'{2:032x}')])
        with self.assertRaises(AssertionError):self.run_check()
    def test_missing_policy(self):
        self.log.remove(next(x for x in self.log if x.startswith('LOCKDOWN_POLICY mode=ON')))
        with self.assertRaises(AssertionError):self.run_check()
    def test_missing_uid_evidence(self):
        self.log.remove(next(x for x in self.log if x.startswith('STREAM_RESULT ')))
        with self.assertRaises(AssertionError):self.run_check()
    def test_direct_accept(self):
        self.host.extend([dict(event='stream-accept',connection=99,family=6,leaf='DIRECT'),dict(event='stream-close',connection=99,family=6,leaf='DIRECT')])
        with self.assertRaises(AssertionError):self.run_check()
    def test_missing_local_close(self):
        self.log.remove(next(x for x in self.log if x.startswith('STREAM_LOCAL_CLOSE ')))
        with self.assertRaises(AssertionError):self.run_check()
    def test_early_deadline(self):
        next(r for r in self.host if r.get('reason')=='deadline')['lifetime_ms']=500
        with self.assertRaises(AssertionError):self.run_check()
    def test_wrong_session_deadline(self):
        close=next(r for r in self.host if r['event']=='stream-close' and r['connection']==2)
        close.update(reason='deadline',lifetime_ms=45000)
        with self.assertRaises(AssertionError):self.run_check()
    def test_fail_missing_terminal(self):
        self.log.remove(next(x for x in self.log if x.startswith('GROUP_LEAF_TERMINAL')))
        with self.assertRaises(AssertionError):self.run_check()
if __name__=='__main__':unittest.main()
