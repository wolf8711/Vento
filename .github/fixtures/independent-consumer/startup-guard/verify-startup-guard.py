"""Strict exact independent positive/negative controls around real stale startup.
No claim of packet behavior during first activation or stale window."""
import collections,json,re,sys
from pathlib import Path
PHASES={"before":"DIRECT","locked-before":"NONE","locked-after":"NONE","after":"DIRECT"}
def check(log,events,peers,packages):
    rows=re.findall(r'INDEPENDENT_CANARY phase=([\w-]+) kind=(\w+) nonce=([0-9a-f]{32}) uid=(\d+) status=(\w+) origin=(\w+) stage=(\S+)',log)
    assert len(rows)==12 and len({(p,k) for p,k,*_ in rows})==12
    assert {p for p,*_ in rows}==set(PHASES)
    assert all({k for p,k,*_ in rows if p==phase}=={"TCP","UDP","DNS"} for phase in PHASES)
    assert len({n for _,_,n,*_ in rows})==12
    uids=dict(re.findall(r"package:(com\.vento\.(?:vpn|fixture\.consumer|fixture\.admin)) uid:(\d+)",packages))
    assert set(uids)=={"com.vento.vpn","com.vento.fixture.consumer","com.vento.fixture.admin"}
    assert len(set(uids.values()))==3 and all(int(v)>=10000 for v in uids.values())
    expected=set()
    for phase,kind,nonce,uid,status,origin,stage in rows:
        assert uid==uids["com.vento.fixture.consumer"]
        leaf=PHASES[phase]
        assert origin==leaf and status==("IO_FAILED" if leaf=="NONE" else "OK"),(phase,kind,status,origin)
        if leaf!="NONE":expected.add((kind,nonce,leaf,4))
    observed=[(r["type"],r["nonce"],r["leaf"],r["family"]) for r in events if r["event"]=="nonce"]
    assert len(observed)==len(expected)==6 and set(observed)==expected,(observed,expected)
    arrivals=collections.Counter((r["event"],r["leaf"],r["family"],r.get("type","TCP")) for r in events if r["event"]!="nonce")
    wanted=collections.Counter(("tcp-accept" if kind=="TCP" else "datagram",leaf,4,kind) for kind,_,leaf,_ in expected)
    assert arrivals==wanted,(arrivals,wanted)
    markers=[
        "INDEPENDENT_CANARY phase=before kind=DNS",
        "LOCKDOWN_POLICY mode=ON owner=true vpn=com.vento.vpn lockdown=true allowlist=0",
        "INDEPENDENT_CANARY phase=locked-before kind=TCP",
        "INDEPENDENT_CANARY phase=locked-before kind=DNS",
        "LOCKDOWN_POLICY mode=READ owner=true vpn=com.vento.vpn lockdown=true allowlist=0",
        "PRODUCT_SOURCE_STAGE persisted=true exact_order=true other_rejected=true exact_health=true",
        "START_GUARD_CLAIMED","START_GUARD_REAL_TUN_OPEN","START_GUARD_REFRESH_PERSISTED revision=2",
        "START_GUARD_PROVISIONAL_DISPOSED","START_GUARD_STALE_REJECTED",
        "LOCKDOWN_POLICY mode=READ owner=true vpn=com.vento.vpn lockdown=true allowlist=0",
        "INDEPENDENT_CANARY phase=locked-after kind=TCP","INDEPENDENT_CANARY phase=locked-after kind=DNS",
        "LOCKDOWN_POLICY mode=READ owner=true vpn=com.vento.vpn lockdown=true allowlist=0",
        "LOCKDOWN_POLICY mode=OFF owner=true vpn=NONE lockdown=false",
        "INDEPENDENT_CANARY phase=after kind=TCP","START_GUARD_FIXTURE_PASS"
    ]
    cursor=0
    for marker in markers:
        if marker.startswith("START_GUARD_") or marker.startswith("PRODUCT_SOURCE_STAGE"):
            assert log.count(marker)==1,marker
        cursor=log.index(marker,cursor)+len(marker)
    assert log.count("LOCKDOWN_POLICY mode=ON ")==1 and log.count("LOCKDOWN_POLICY mode=OFF ")==1
    assert log.count("LOCKDOWN_POLICY mode=READ ")==3
    assert not any(p["event"] in ("tls","origin-accept","health","health-rejected") for p in peers)
    for p in peers:
        if p["event"]=="health-tls":
            assert p["leaf"] in ("A","B") and p["method"]=="HEAD" and p["path"]=="/health" and p["host"]=="10.0.2.2:38090"
    return len(observed)
if __name__=="__main__":
    log=Path(sys.argv[1]).read_text()
    events=[json.loads(line) for line in Path(sys.argv[2]).read_text().splitlines()]
    peers=[json.loads(line) for line in Path(sys.argv[3]).read_text().splitlines()]
    print("START_GUARD_HOST_ORACLE_PASS nonces=%d"%check(log,events,peers,Path(sys.argv[4]).read_text()))
