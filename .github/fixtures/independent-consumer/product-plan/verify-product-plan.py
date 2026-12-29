"""Add exact persisted-source + HTTPS-health checks to the unchanged independent
IPv4 lockdown and native terminal oracle."""
import json,re,sys
from pathlib import Path
from verify_lockdown_import import check as verify_lockdown

def verify(log,events,peers,packages):
    result=verify_lockdown(log,events,peers,packages)
    expected=[
        "PRODUCT_SOURCE_STAGE persisted=true exact_order=true other_rejected=true exact_health=true",
        "PRODUCT_SOURCE_STAGE worker_revalidated=true",
        "LOCKDOWN_SERVICE_CONFIRMED",
        "GROUP_SELECTION_READY phase=active-a member=vento-member-0",
        "GROUP_SELECTION_READY phase=active-b member=vento-member-1",
        "LOCKDOWN_FIXTURE_PASS",
    ]
    pos=0
    for marker in expected:
        assert log.count(marker)==1, marker
        pos=log.index(marker,pos)+len(marker)
    health=[p for p in peers if p["event"]=="health-tls"]
    assert {p["leaf"] for p in health}=={"A","B"},health
    assert all(p["method"]=="HEAD" and p["path"]=="/health" and p["host"]=="10.0.2.2:38090"
               and p["version"] in ("TLSv1.2","TLSv1.3") for p in health)
    assert not any(p["event"] in ("health","health-rejected") for p in peers)
    return result,len(health)

if __name__=="__main__":
    log=Path(sys.argv[1]).read_text()
    events=[json.loads(line) for line in Path(sys.argv[2]).read_text().splitlines()]
    peers=[json.loads(line) for line in Path(sys.argv[3]).read_text().splitlines()]
    result,health=verify(log,events,peers,Path(sys.argv[4]).read_text())
    print("PRODUCT_PLAN_HOST_ORACLE_PASS tls=%d independent_nonces=%d health_tls=%d"%(*result,health))
