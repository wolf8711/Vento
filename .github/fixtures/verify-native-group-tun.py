"""Cross-check each successful Android native tuple with independent host TLS
and SOCKS backend connection evidence. Absence of a direct TLS nonce alone is
not enough: direct accept count must equal positive controls."""
import collections,json,re,sys
from pathlib import Path
events=[json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
text="\n".join(p.read_text(errors="replace") for p in Path(sys.argv[2]).rglob("*") if p.is_file() and "logcat" in p.name.lower())
passes=set(re.findall(r"GROUP_TUN_PASS mode=(\w+)",text))
assert passes=={"FASTEST","FAILOVER","BALANCER"},passes
matches=set(re.findall(r"GROUP_TUN_TLS mode=(\w+) phase=([\w-]+) leaf=(\w+) nonce=([0-9a-f]+) net=(\d+) src=([\w.]+) sport=(\d+) dst=10\.0\.2\.2:38091",text))
assert matches, "test logcat marker missing"
origins=collections.defaultdict(list)
for e in events:
    if e["event"]=="tls":origins[e["nonce"]].append(e)
backends={(e["leaf"],tuple(e["backend"])) for e in events if e["event"]=="socks"}
direct=set()
for mode,phase,leaf,nonce,net,src,sport in matches:
    o=origins[nonce]
    assert len(o)==1 and o[0]["leaf"]==leaf,(mode,phase,leaf,nonce,o)
    if phase in ("before","after"):
        assert leaf=="DIRECT" and net=="0"
        direct.add(nonce)
    else:
        assert leaf in ("A","B") and int(net)>0 and src!="direct" and int(sport)>0
        assert (leaf,tuple(o[0]["peer"])) in backends,(leaf,o)
        assert phase!="all-down"
assert len(direct)==6
assert sum(e["event"]=="origin-accept" and e["leaf"]=="DIRECT" for e in events)==6,"unexpected direct TCP connection"
assert set(origins)=={m[3] for m in matches}, "missing Android tuple or unexpected TLS nonce"
for mode in passes:
    rows=[m for m in matches if m[0]==mode and m[1] not in ("before","after")]
    assert len({m[4] for m in rows})==1,(mode,"network changed")
    assert {"initial","failover","recover"}<={m[1] for m in rows}
assert {e["leaf"] for e in events if e["event"]=="health"}=={"A","B"}
print("Exact Android TLS/TUN host fixture cross-check passed",len(matches),"requests")
