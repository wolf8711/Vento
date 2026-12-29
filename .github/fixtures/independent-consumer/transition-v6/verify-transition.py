"""Independent exact established IPv6 TCP gate with actual DPM brackets."""
import ipaddress,json,re,sys
from pathlib import Path
from verify_stream import verify

STEPS=[
 ('before-open','old-direct','open','DIRECT'),('before-confirm','old-direct','pulse','DIRECT'),
 ('locked-before','old-direct','pulse','NONE'),('locked-fresh','blocked-start','open','NONE'),
 ('active-a-open','old-a','open','A'),('active-a-confirm','old-a','pulse','A'),
 ('failed-a','old-a','pulse','NONE'),('active-b-open','old-b','open','B'),('active-b-confirm','old-b','pulse','B'),
 ('all-down-old-b','old-b','pulse','NONE'),('all-down-fresh','blocked-all','open','NONE'),
 ('park-old-b','old-b','pulse','NONE'),('park-old-direct','old-direct','pulse','NONE'),('park-fresh','blocked-park','open','NONE'),
 ('after-open','new-direct','open','DIRECT'),('after-confirm','new-direct','pulse','DIRECT')]

def check(log,host,peers,packages):
    p=re.findall(r'STREAM_PLAN token=([0-9a-f]{32}) phase=([\w-]+) session=([\w-]+) op=(open|pulse) nonce=([0-9a-f]{32}) family=(\d) origin=(\w+)',log)
    assert len(p)==len(STEPS)
    assert [(phase,session,op,origin) for token,phase,session,op,nonce,family,origin in p]==STEPS,p
    tokens={x[0] for x in p};assert len(tokens)==1;token=next(iter(tokens))
    assert all(x[5]=='6' for x in p)
    def fields(line):return dict(x.split('=',1) for x in line.split())
    actual=re.findall(r'STREAM_RESULT (token=.+)',log)
    observed=re.findall(r'STREAM_OBSERVED phase=([\w-]+) (token=.+)',log)
    assert len(observed)==len(actual)==len(p)
    assert [x[1] for x in observed]==actual,'consumer and controller records differ'
    assert [x[0] for x in observed]==[x[0] for x in STEPS]
    result=[fields(x) for x in actual]
    uids=dict(re.findall(r'package:(com\.vento\.(?:vpn|fixture\.(?:consumer|admin))) uid:(\d+)',packages))
    assert set(uids)=={'com.vento.vpn','com.vento.fixture.consumer','com.vento.fixture.admin'} and len(set(uids.values()))==3 and all(int(x)>=10000 for x in uids.values())
    uid=uids['com.vento.fixture.consumer'];pids={x['pid'] for x in result};assert len(pids)==1;pid=next(iter(pids));assert int(pid)>0
    assert all(x['token']==token and x['uid']==uid and x['pid']==pid for x in result)
    assert log.count(f'STREAM_READY token={token} uid={uid} pid={pid}')==1
    assert log.count(f'STREAM_FINISHED token={token} count={len(STEPS)} ok=true')==1
    assert log.count(f'STREAM_CONTROLLER_FINISHED token={token} count={len(STEPS)}')==1
    receipt=re.findall(r'STREAM_COMMAND_RECEIVED token=([0-9a-f]{32}) op=(open|pulse) session=([\w-]+) nonce=([0-9a-f]{32}) uid=(\d+) pid=(\d+)',log)
    assert receipt==[(t,op,s,n,uid,pid) for t,_,s,op,n,_,_ in p], 'command delivery not witnessed exactly once'
    assert 'STREAM_QUEUE_OVERFLOW' not in log
    for t,phase,session,op,n,_,_ in p:
        planned=log.index(f'STREAM_PLAN token={t} phase={phase} session={session} op={op} nonce={n}')
        received=log.index(f'STREAM_COMMAND_RECEIVED token={t} op={op} session={session} nonce={n} uid={uid} pid={pid}')
        resulted=log.index(f'STREAM_RESULT token={t} session={session} nonce={n}')
        assert planned<received<resulted, 'control event ordering'
    for row,expected in zip(result,p):
        _,_,session,op,nonce,family,_=expected
        assert (row['session'],row['op'],row['nonce'],row['family'],row['attempted'])==(session,op,nonce,family,'true')
    # Exact same observed local tuple on each successful existing socket pair.
    positive={}
    for r in result:
        if r['status']=='OK':
            assert r['stage']=='complete' and int(r['port'])>0 and r['source'] not in ('NONE','0.0.0.0','::')
            address=ipaddress.ip_address(r['source'].split('%')[0])
            assert address.version==6 and not address.ipv4_mapped
            if r['origin']=='DIRECT':
                assert address in ipaddress.ip_network('fec0::/64'),address
            else:
                assert address==ipaddress.ip_address('fdfe:dcba:9876::1'),address
            v=(r['source'],r['port']);assert positive.setdefault(r['session'],v)==v
    plan=[dict(nonce=n,session=s,family=int(f),origin=o) for _,_,s,_,n,f,o in p]
    rows=[dict(**{k:r[k] for k in ('nonce','session','origin','status')},family=int(r['family']),attempted=r['attempted']=='true') for r in result]
    counts=verify(plan,rows,host)
    # The ordinary UID closes every local socket object, even blocked attempts.
    # An old physical socket's FIN can be blocked by lockdown. Host deadline
    # is only fixture-side cleanup, never evidence of a transmitted FIN.
    local=re.findall(r'STREAM_LOCAL_CLOSE token=([0-9a-f]{32}) session=([\w-]+) uid=(\d+) pid=(\d+) closed=(\w+)',log)
    wanted_sessions={x['session'] for x in plan}
    assert len(local)==len(wanted_sessions) and {x[1] for x in local}==wanted_sessions
    assert all(t==token and u==uid and pi==pid and closed=='true' for t,_,u,pi,closed in local)
    old_direct=next(x['connection'] for x in host if x.get('nonce')==p[0][4])
    close_reasons={}
    for r in host:
        if r['event']!='stream-close':continue
        reason=r.get('reason');lifetime=r.get('lifetime_ms');conn=r['connection']
        assert isinstance(lifetime,int) and lifetime>=0
        if reason=='deadline':assert conn==old_direct and 44500<=lifetime<=55000, (conn,lifetime)
        else:assert reason in ('eof','reset'), (conn,reason)
        close_reasons[conn]=reason
    assert len(close_reasons)==4
    print('STREAM_HOST_CLOSE_REASONS '+str(close_reasons))
    # Strict order: system readback, actual TUN, established consumer attempts,
    # park without disabling policy, second readback and explicit OFF.
    def phase(q):return 'STREAM_OBSERVED phase='+q+' '
    read='LOCKDOWN_POLICY mode=READ owner=true vpn=com.vento.vpn lockdown=true allowlist=0'
    markers=[phase('before-confirm'),'LOCKDOWN_POLICY mode=ON owner=true vpn=com.vento.vpn lockdown=true allowlist=0',phase('locked-before'),phase('locked-fresh'),read,'LOCKDOWN_SERVICE_CONFIRMED',read,'GROUP_SELECTION_READY phase=active-a member=vento-member-0',phase('active-a-open'),phase('active-a-confirm'),'GROUP_TCP_RECOVERED','GROUP_SELECTION_READY phase=active-b member=vento-member-1',phase('failed-a'),phase('active-b-open'),phase('active-b-confirm'),phase('all-down-old-b'),phase('all-down-fresh'),'LOCKDOWN_TUN_PARKED','LOCKDOWN_PARK_SERVICE always=false locked=false',read,phase('park-old-b'),phase('park-old-direct'),phase('park-fresh'),read,'LOCKDOWN_PARK_OBSERVED','LOCKDOWN_PARK_CONFIRMED','LOCKDOWN_POLICY mode=OFF owner=true vpn=NONE lockdown=false',phase('after-open'),phase('after-confirm'),'STREAM_CONTROLLER_FINISHED','STREAM_FIXTURE_PASS']
    cursor=0
    for marker in markers:
        where=log.find(marker,cursor);assert where>=cursor,marker;cursor=where+len(marker)
    for name,count in [('ON',1),('READ',4),('OFF',1)]:assert log.count('LOCKDOWN_POLICY mode='+name+' ')==count
    tls={n:leaf for leaf,n in re.findall(r'GROUP_TUN_TLS mode=FAILOVER phase=\S+ leaf=([AB]) nonce=([0-9a-f]{32}) ',log)}
    terminals={n:leaf for n,leaf in re.findall(r'GROUP_LEAF_TERMINAL mode=FAILOVER phase=\S+ nonce=([0-9a-f]{32}) host=([AB]) .*? accepted=true',log)}
    pre=set(re.findall(r'GROUP_PROBE_PREPAYLOAD mode=FAILOVER phase=\S+ nonce=([0-9a-f]{32})',log))
    witness=[(r['nonce'],r['leaf']) for r in peers if r['event']=='tls']
    assert len(tls)>=6 and len(witness)==len(tls) and tls==terminals==dict(witness) and set(tls)<=pre
    assert not any(r['event']=='origin-accept' and r['leaf']=='DIRECT' for r in peers)
    relays=[r for r in peers if r['event']=='ipv6-stream-relay']
    assert len(relays)==2 and {r['leaf'] for r in relays}=={'A','B'},relays
    for r in relays:
        assert r['requested']=='fec0::2' and r['port']==38104
        assert r['backend'][0]=='::1' and r['backend'][1]==(38114 if r['leaf']=='A' else 38124),r
    return counts

if __name__=='__main__':
    log,host,peers,packages=sys.argv[1:]
    read=lambda p:[json.loads(x) for x in Path(p).read_text().splitlines() if x.strip()]
    print('ESTABLISHED_LOCKDOWN_ORACLE_PASS successful=%d blocked=%d unique_connections=%d' % check(Path(log).read_text(),read(host),read(peers),Path(packages).read_text()))
