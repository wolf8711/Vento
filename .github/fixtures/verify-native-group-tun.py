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

# New separate gate: require one terminal connection event for every independently
# successful VPN TLS tuple, and compare the reported member to host-side oracle.
leaf_rows=re.findall(r"GROUP_LEAF_TERMINAL mode=(\w+) phase=([\w-]+) nonce=([0-9a-f]+) host=(\w+) port=(\d+) actual=([\w-]+) chain=([\w,-]+) accepted=(true|false)",text)
vpn_rows={m[3]:m for m in matches if m[1] not in ("before","after")}
assert len(leaf_rows)==len(vpn_rows),("terminal row coverage",len(leaf_rows),len(vpn_rows))
assert len({r[2] for r in leaf_rows})==len(leaf_rows),"duplicate terminal nonce"
bad=[]
for mode,phase,nonce,host,port,actual,chain,accepted in leaf_rows:
    assert nonce in vpn_rows
    row=vpn_rows[nonce]
    assert (mode,phase,host,port)==(row[0],row[1],row[2],row[6])
    expected={"A":"vento-member-0","B":"vento-member-1"}[host]
    if accepted!="true" or actual!=expected or chain!=expected+",proxy":
        bad.append((mode,phase,host,actual))
print("Terminal native metadata independently checked",len(leaf_rows),"mismatches",len(bad),flush=True)
assert not bad,bad
assert set(re.findall(r"GROUP_LEAF_PASS mode=(\w+)",text))==passes

# A successful VPN TLS request must have passed the engine-owned admission
# before the test invoked the first TLS handshake. Failed attempts may have
# acquired admission before upstream TLS failed, but never direct controls.
prepayload=re.findall(r"GROUP_PROBE_PREPAYLOAD mode=(\w+) phase=([\w-]+) nonce=([0-9a-f]+)",text)
assert len(prepayload)==len(set(prepayload)), "duplicate prepayload markers"
assert {(m[0],m[1],m[3]) for m in vpn_rows.values()} <= set(prepayload), "missing prepayload admission"
assert not ({m[3] for m in matches if m[1] in ("before","after")} & {r[2] for r in prepayload})
assert set(re.findall(r"GROUP_PROBE_NEGATIVE_PASS mode=(\w+)",text))==passes
assert set(re.findall(r"GROUP_PROBE_ROUTE_PUBLISHED mode=(\w+)",text))==passes
assert set(re.findall(r"GROUP_PROBE_REVOKED mode=(\w+)",text))==passes
assert set(re.findall(r"GROUP_PROBE_LOCAL_DNS_DENIED mode=(\w+)",text))==passes
assert text.count("GROUP_PROBE_DIRECT_POLICY_DENIED")==1
print("Engine-owned source-pinned prepayload admissions",len(prepayload),"negative modes",len(passes))
