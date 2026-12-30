"""Verify two exact TUN payloads and controlled failover with independent controlled peer evidence."""
import json,re,sys
from pathlib import Path
log=Path(sys.argv[1]).read_text()
events=[json.loads(line) for line in Path(sys.argv[2]).read_text().splitlines()]
assert "PROVIDER_RUNTIME_CA_PRESENT" in log
assert re.search(r"PROVIDER_RUNTIME_CACHE exact_hits=100 elapsed_ms=\d+",log),log
assert re.search(r"PROVIDER_RUNTIME_CACHE_LARGE stored_profiles=502 exact_hits=100 elapsed_ms=\d+",log),log
assert "PROVIDER_RUNTIME_CACHE_INVALIDATION raw_profiles=true options=true routing=true raw_source=true" in log
assert "PROVIDER_RUNTIME_PUBLICATION_CACHE cold_miss=true raw_profiles_miss=true raw_policy_miss=true restored_hit=true" in log
assert "PROVIDER_RUNTIME_ACTIVE source_exact=true no_single_authority=true" in log
assert "PROVIDER_RUNTIME_RETIRED refresh=true lockdown=true no_fallback=true" in log
assert "PROVIDER_RUNTIME_PASS" in log
# A running VPN's public flags must not be used as evidence of a detached
# interval without measuring those intervals independently. Preserve the
# exact per-API observations rather than expecting detached flags to be true.
observed=re.findall(r"PUBLIC_LOCKDOWN phase=(before_establish|active|after_park) always_on=(true|false|unknown) lockdown=(true|false|unknown)",log)
assert [phase for phase,_,_ in observed]==["before_establish","active","after_park"],observed
assert observed[1]==("active","true","true"),observed
assert "LOCKDOWN_READBACK mode=ON valid=true" in log
assert "LOCKDOWN_READBACK mode=READ valid=true" in log
assert "LOCKDOWN_READBACK mode=OFF valid=true" in log
print("PUBLIC_LOCKDOWN_OBSERVATIONS",*observed)
w=re.findall(r"PROVIDER_RUNTIME_PAYLOAD nonce=([a-f0-9]{32}) peer=([AB]) exact_terminal=true",log)
assert len(w)==2 and [leaf for _,leaf in w]==["A","B"] and len({nonce for nonce,_ in w})==2,w
payload=[e for e in events if e["kind"]=="payload"]
assert payload==[{"kind":"payload","leaf":leaf,"nonce":nonce} for nonce,leaf in w],payload
switch=[i for i,e in enumerate(events) if e["kind"]=="peer_switch"]
assert len(switch)==1 and events[switch[0]]=={"kind":"peer_switch","before":"A","after":"B"},events
a,b=[i for i,e in enumerate(events) if e["kind"]=="payload"]
assert a<switch[0]<b,events
assert any(e["kind"]=="health" and e["leaf"]=="A" for e in events[:a]),events
assert any(e["kind"]=="health" and e["leaf"]=="B" for e in events[switch[0]:b]),events
assert any(e["kind"]=="unavailable" and e["leaf"]=="A" for e in events[switch[0]:b]),events
for nonce,leaf in w:
    assert sum(e["kind"]=="socks" and e["port"]==38091 and e["leaf"]==leaf for e in events)==1,events
assert not any(e.get("leaf")=="DIRECT" for e in events),events
print("PROVIDER_EXACT_SOURCE_FAILOVER_PASS",*w)
