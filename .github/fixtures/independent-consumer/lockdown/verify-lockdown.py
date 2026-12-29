"""Independent exact canary/terminal witness verification; test only, IPv4."""
import collections,json,re,sys
from pathlib import Path
PHASES={'before':'DIRECT','locked-before':'NONE','active-a':'A','active-b':'B','all-down':'NONE','locked-after':'NONE','after':'DIRECT'}
KINDS={'TCP','UDP','DNS'}

def check(log,events,peers,packages):
    matches=re.findall(r'INDEPENDENT_CANARY phase=([\w-]+) kind=(\w+) nonce=([0-9a-f]{32}) uid=(\d+) status=(\w+) origin=(\w+) stage=(\S+)',log)
    assert len(matches)==21 and len({(p,k) for p,k,*_ in matches})==21,matches
    assert {p for p,*_ in matches}==set(PHASES)
    assert all({k for p,k,*_ in matches if p==phase}==KINDS for phase in PHASES)
    assert len({n for _,_,n,*_ in matches})==21
    assert len({uid for *_,uid,st,o,stage in matches})==1
    uids=dict(re.findall(r"package:(com\.vento\.(?:vpn|fixture\.consumer)) uid:(\d+)",packages))
    assert set(uids)=={"com.vento.vpn","com.vento.fixture.consumer"} and len(set(uids.values()))==2,uids
    assert {uid for *_,uid,st,o,stage in matches}=={uids["com.vento.fixture.consumer"]},uids
    expected=set()
    for phase,kind,nonce,uid,status,origin,stage in matches:
        leaf=PHASES[phase]
        assert int(uid)>=10000
        assert origin==leaf and status==('IO_FAILED' if leaf=='NONE' else 'OK'),(phase,kind,status,origin)
        if leaf!='NONE':expected.add((kind,nonce,leaf,4))
    observed=[(r['type'],r['nonce'],r['leaf'],r['family']) for r in events if r['event']=='nonce']
    assert len(observed)==len(expected)==12 and set(observed)==expected,(observed,expected)
    # Payload-less TCP accept and malformed datagrams also count. No unapproved arrivals.
    arrivals=collections.Counter((r['event'],r['leaf'],r['family'],r.get('type','TCP')) for r in events if r['event']!='nonce')
    wanted=collections.Counter(('tcp-accept' if kind=='TCP' else 'datagram',leaf,4,kind) for kind,_,leaf,_ in expected)
    assert arrivals==wanted,(arrivals,wanted)
    assert 'INDEPENDENT_CANARY_PASS' in log and 'LOCKDOWN_FIXTURE_PASS' in log
    # The physical pre/post controls, blocked pre/post TUN, and actual service
    # state markers must be ordered in the same execution. Every blocked
    # phase must follow a positive DPM readback with no exemption.
    markers=[
        'INDEPENDENT_CANARY phase=before kind=DNS',
        'LOCKDOWN_POLICY mode=ON owner=true vpn=com.vento.vpn lockdown=true allowlist=0',
        'INDEPENDENT_CANARY phase=locked-before kind=TCP',
        'INDEPENDENT_CANARY phase=locked-before kind=DNS',
        'LOCKDOWN_POLICY mode=READ owner=true vpn=com.vento.vpn lockdown=true allowlist=0',
        'LOCKDOWN_SERVICE_CONFIRMED',
        'LOCKDOWN_POLICY mode=READ owner=true vpn=com.vento.vpn lockdown=true allowlist=0',
        'INDEPENDENT_CANARY phase=active-a kind=TCP',
        'INDEPENDENT_CANARY phase=active-b kind=TCP',
        'INDEPENDENT_CANARY phase=all-down kind=DNS',
        'LOCKDOWN_TUN_PARKED',
        'LOCKDOWN_PARK_SERVICE always=false locked=false',
        'LOCKDOWN_POLICY mode=READ owner=true vpn=com.vento.vpn lockdown=true allowlist=0',
        'INDEPENDENT_CANARY phase=locked-after kind=TCP',
        'INDEPENDENT_CANARY phase=locked-after kind=DNS',
        'LOCKDOWN_POLICY mode=READ owner=true vpn=com.vento.vpn lockdown=true allowlist=0',
        'LOCKDOWN_PARK_OBSERVED',
        'LOCKDOWN_PARK_CONFIRMED',
        'LOCKDOWN_POLICY mode=OFF owner=true vpn=NONE lockdown=false',
        'INDEPENDENT_CANARY phase=after kind=TCP',
        'LOCKDOWN_FIXTURE_PASS',
    ]
    cursor=0
    for marker in markers:
        where=log.find(marker,cursor)
        assert where>=cursor,marker
        cursor=where+len(marker)
    assert log.count('LOCKDOWN_POLICY mode=ON ')==1
    assert log.count('LOCKDOWN_POLICY mode=OFF ')==1
    assert log.count('LOCKDOWN_POLICY mode=READ ')==4
    assert log.count('LOCKDOWN_SERVICE_CONFIRMED')==1
    assert log.count('LOCKDOWN_TUN_PARKED')==1
    assert log.count('LOCKDOWN_PARK_CONFIRMED')==1
    admin=re.findall(r'package:com\.vento\.fixture\.admin uid:(\d+)',packages)
    assert len(admin)==1 and admin[0] not in uids.values() and int(admin[0])>=10000

    # Existing TLS readiness probes continue to require exact native terminal
    # matching and prepayload markers; no direct TCP accepts are permitted.
    tls={n:leaf for leaf,n in re.findall(r'GROUP_TUN_TLS mode=FAILOVER phase=\S+ leaf=([AB]) nonce=([0-9a-f]{32}) ',log)}
    terminals={n:leaf for n,leaf in re.findall(r'GROUP_LEAF_TERMINAL mode=FAILOVER phase=\S+ nonce=([0-9a-f]{32}) host=([AB]) .*? accepted=true',log)}
    pre=set(re.findall(r'GROUP_PROBE_PREPAYLOAD mode=FAILOVER phase=\S+ nonce=([0-9a-f]{32})',log))
    host_tls={r['nonce']:r['leaf'] for r in peers if r['event']=='tls'}
    assert len(tls)>=6 and tls==terminals==host_tls and set(tls)<=pre,(tls,terminals,host_tls)
    assert not any(r['event']=='origin-accept' and r['leaf']=='DIRECT' for r in peers)
    return len(tls),len(observed)

if __name__=='__main__':
    log=Path(sys.argv[1]).read_text()
    events=[json.loads(line) for line in Path(sys.argv[2]).read_text().splitlines()]
    peers=[json.loads(line) for line in Path(sys.argv[3]).read_text().splitlines()]
    print('LOCKDOWN_HOST_ORACLE_PASS tls=%d independent_nonces=%d'%check(log,events,peers,Path(sys.argv[4]).read_text()))
