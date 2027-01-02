"""Verify two exact TUN payloads and controlled failover with independent controlled peer evidence."""
import json,re,sys
from pathlib import Path
log=Path(sys.argv[1]).read_text()
events=[json.loads(line) for line in Path(sys.argv[2]).read_text().splitlines()]
split=re.findall(r"NATIVE_SPLIT_TUN_PASS case=(INCLUDE_SELF|EXCLUDE_SELF|INCLUDE_PEER|EXCLUDE_PEER) own_nonce=([0-9a-f]{32}) own_route=(PROXY|DIRECT) peer_nonce=([0-9a-f]{32}) peer_route=(PROXY|DIRECT) distinct_uid=true",log)
assert sorted((mode,own_route,peer_route) for mode,_,own_route,_,peer_route in split)==sorted([
    ("INCLUDE_SELF","PROXY","DIRECT"),("EXCLUDE_SELF","DIRECT","PROXY"),
    ("INCLUDE_PEER","DIRECT","PROXY"),("EXCLUDE_PEER","PROXY","DIRECT")]),split
wanted=[{"kind":"split_payload","leaf":leaf,"nonce":n} for _,a,ar,b,br in split for n,leaf in [(a,ar),(b,br)]]
assert len({x["nonce"] for x in wanted})==8
assert [e for e in events if e["kind"]=="split_payload"]==wanted
assert not any(e["kind"]=="split_bad_payload" for e in events)
print("NATIVE_TWO_APP_ROUTING_PASS include_proxy=2 include_direct=2 exclude_proxy=2 exclude_direct=2 distinct_uid=1")
# The explicit split-routing direct canaries belong to this isolated test only,
# and must not weaken the existing staged group no-direct checks.
events=[e for e in events if e["kind"]!="split_payload"]
assert "PROVIDER_RUNTIME_CA_PRESENT" in log
assert log.count("NATIVE_APP_ROUTING_GUARD_PASS valid=2 missing_rejected=2 unpublished=2")==3
assert log.count("NATIVE_APP_ROUTING_STORE_PASS preserved=2 explicit_removed=2")==3
assert log.count("NATIVE_APP_ROUTING_CORRUPT_PASS rejected=2 untouched=2 explicit_reset=2 valid_preserved=2")==3
assert log.count("NATIVE_SPLIT_STACK product=gvisor")==4
raw_platform=re.findall(r"NATIVE_APP_ROUTING_RAW_PLATFORM exclude=(true|false) missing_accepted=(true|false)",log)
assert [kind for kind,_ in raw_platform]==["false","true"]*3,raw_platform
print("NATIVE_ANDROID_BUILDER_ROUTING_GUARD_PASS valid=6 missing_rejected=6 unpublished=6 raw_platform_accepted="+str(sum(v=="true" for _,v in raw_platform)))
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
observed=re.findall(r"PUBLIC_LOCKDOWN phase=(before_establish|parked|active|after_park) always_on=(true|false|unknown) lockdown=(true|false|unknown)",log)
assert [phase for phase,_,_ in observed]==["before_establish","parked","active","after_park"],observed
assert observed[1]==("parked","true","true") and observed[2]==("active","true","true"),observed
all_parked=re.findall(r"PROVIDER_PARK_SINK nonce=([a-f0-9]{32}) exact_udp=true ipv4_default=true ipv6_default=true echo=false(?: scenario=(cancel_parked|cancel_replacement))?",log)
assert len(all_parked)==3 and [s for _,s in all_parked]==["cancel_parked","cancel_replacement",""],all_parked
assert len({n for n,_ in all_parked})==3 and not any(e.get("nonce") in {n for n,_ in all_parked} for e in events),events
parked=[n for n,s in all_parked if not s]
cancels=re.findall(r"PROVIDER_START_CANCEL_PASS boundary=(parked|replacement) revision=(\d+) no_publication=true no_route=true lockdown_readback=true elapsed_ms=(\d+)",log)
assert [(b,r) for b,r,_ in cancels]==[("parked","1"),("replacement","2")],cancels
assert all(0<=int(ms)<=20000 for _,_,ms in cancels),cancels
handover=re.findall(r"PROVIDER_PARK_HANDOVER native_replaced=true lockdown=true no_forwarder=true(?: scenario=(cancel_parked|cancel_replacement))?",log)
assert handover==["cancel_replacement",""],handover
assert log.index("PROVIDER_START_CANCEL_PASS boundary=parked")<log.index("PROVIDER_PARK_HANDOVER native_replaced=true lockdown=true no_forwarder=true scenario=cancel_replacement")<log.index("PROVIDER_START_CANCEL_PASS boundary=replacement")<log.index("PROVIDER_RUNTIME_ACTIVE")
print("PROVIDER_REAL_START_CANCEL_PASS",*cancels,"no_peer_park_nonce=1")
assert "PROVIDER_PARK_HANDOVER native_replaced=true lockdown=true no_forwarder=true" in log
assert log.index("PROVIDER_PARK_SINK nonce="+parked[0])<log.rindex("PROVIDER_PARK_HANDOVER")<log.index("PROVIDER_RUNTIME_ACTIVE")
assert not any(e.get("nonce")==parked[0] for e in events),events
print("PROVIDER_PARK_PREFLIGHT_PASS",parked[0],"observed_in_tun=1 peer=0")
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
traffic_socks=[i for i,e in enumerate(events) if e["kind"]=="socks" and e["port"]==38091]
assert [events[i]["leaf"] for i in traffic_socks]==["A","B","B","B"],events
# Require both earlier zero-byte live member observations and the independent
# peer-side closure of the third held socket without any TLS/application byte.
live=re.findall(r"PROVIDER_PREPAYLOAD_OBSERVATION peer=([AB]) events=(\d+) zero_byte_events=(\d+) exact_zero=true exact_nonzero=false terminal_matches=true fixture_only=true",log)
assert [leaf for leaf,_,_ in live]==["A","B"] and all(int(n)>=int(z)>0 for _,n,z in live),live
ready=re.findall(r"PROVIDER_ZERO_TCP_READY peer=B exact_zero=true events=(\d+) no_tls=true",log)
assert len(ready)==1 and int(ready[0])>0,ready
retained="PROVIDER_ZERO_TCP_SIBLING_RETAINED exact_source=true local_open=true no_tls=true"
retired=re.findall(r"PROVIDER_ZERO_TCP_RETIRED peer=B local_closed=true stale_rejected=true no_tls=true elapsed_ms=(\d+)",log)
assert log.count(retained)==1 and len(retired)==1 and 0<=int(retired[0])<=5000,retired
assert log.index("PROVIDER_ZERO_TCP_READY")<log.index(retained)<log.index("PROVIDER_ZERO_TCP_RETIRED"),log
zero_peer=[(i,e) for i,e in enumerate(events) if e["kind"]=="zero_payload_close"]
assert len(zero_peer)==1,zero_peer
zi,ze=zero_peer[0]
assert ze["leaf"]=="B" and ze["reason"] in {"client_eof","client_reset"} and ze["uplink"]==ze["downlink"]==0 and 0<int(ze["ms"])<7000,ze
assert traffic_socks[-1]<zi,events
print("PROVIDER_ZERO_TCP_PEER_CLOSE_PASS exact_zero=1 sibling_retained=1 retired=1 no_payload=1 peer_close="+ze["reason"],"ms="+str(ze["ms"]))
assert not any(e.get("leaf")=="DIRECT" for e in events),events
print("PROVIDER_EXACT_SOURCE_FAILOVER_PASS",*w)

# Each UDP nonce was carried exactly once by the selected peer, and closing
# that exact native ID retired the SOCKS association; no direct listener hit.
udp=re.findall(r"PROVIDER_RUNTIME_UDP nonce=([a-f0-9]{32}) peer=([AB]) exact_terminal=true closed=true",log)
assert len(udp)==2 and [leaf for _,leaf in udp]==["A","B"] and len({n for n,_ in udp})==2,udp
assert not ({n for n,_ in udp}&{n for n,_ in w})
assert "PROVIDER_RUNTIME_UDP_RETIRED stale_blocked=true" in log
held=re.findall(r"PROVIDER_RUNTIME_UDP_HELD_RETIRED nonce=([a-f0-9]{32}) peer=B local_closed=true elapsed_ms=(\d+)",log)
assert len(held)==1 and 0<=int(held[0][1])<=5000,held
sibling="PROVIDER_RUNTIME_SIBLING_RETAINED changed_ids=true exact_source=true tcp_held=true udp_held=true same_network=true"
assert log.count(sibling)==1, "sibling refresh did not preserve both active socket owners"
assert log.index(sibling)<log.index("PROVIDER_RUNTIME_TCP_HELD_RETIRED")
print("PROVIDER_SIBLING_REFRESH_LIVE_PASS changed_ids=1 exact_source=1 tcp=1 udp=1 same_network=1")
held_tcp=re.findall(r"PROVIDER_RUNTIME_TCP_HELD_RETIRED nonce=([a-f0-9]{32}) peer=B local_closed=true stale_rejected=true elapsed_ms=(\d+)",log)
assert len(held_tcp)==1 and 0<=int(held_tcp[0][1])<=5000,held_tcp
tcp_nonce=held_tcp[0][0]
assert tcp_nonce not in {n for n,_ in w+udp+held}
assert re.findall(r"TCP_HELD_READ_RELEASE mode=(eof|io_closed)",log) in (["eof"],["io_closed"])
assert [e for e in events if e["kind"]=="held_tcp_prefix"]==[{"kind":"held_tcp_prefix","leaf":"B","nonce":tcp_nonce}]
tcp_close=[e for e in events if e["kind"]=="held_tcp_closed"]
assert len(tcp_close)==1 and tcp_close[0]["leaf"]=="B" and tcp_close[0]["nonce"]==tcp_nonce and 0<=tcp_close[0]["ms"]<7000,tcp_close
assert not any(e["kind"] in {"held_tcp_unexpected_data","held_tcp_close_failed"} for e in events)
prefix_idx=next(i for i,e in enumerate(events) if e["kind"]=="held_tcp_prefix")
close_idx=next(i for i,e in enumerate(events) if e["kind"]=="held_tcp_closed")
assert b<prefix_idx<close_idx,events
print("PROVIDER_HELD_TCP_RETIRE_PASS",tcp_nonce,held_tcp[0][1],"native_peer_closed=1 local_closed=1 stale_rejected=1 direct=0")
release=re.findall(r"UDP_HELD_READ_RELEASE mode=(socket_closed|timeout_closed)",log)
assert len(release)==1,release
print("PROVIDER_HELD_UDP_READ_RELEASE",release[0])
assert held[0][0] not in {n for n,_ in udp+w}
all_udp=udp+[(held[0][0],"B")]
assert [e for e in events if e["kind"]=="udp_assoc"]==[{"kind":"udp_assoc","leaf":leaf} for _,leaf in all_udp]
for kind in ("udp_payload","udp_closed"):
    assert [e for e in events if e["kind"]==kind]==[{"kind":kind,"leaf":leaf,"nonce":n} for n,leaf in all_udp],events
requests=[e for e in events if e["kind"]=="udp_request"]
assert len(requests)==3 and [e["leaf"] for e in requests]==[leaf for _,leaf in all_udp],requests
assert all(e["destination"]=="private-v4-loopback" for e in requests),requests
assert not any(e["kind"] in {"udp_direct","udp_bad_payload","udp_bad_control","udp_timeout","udp_unavailable","udp_bad_header"} for e in events)
ue=[i for i,e in enumerate(events) if e["kind"]=="udp_payload"]
assert ue[0]<a<switch[0]<b<ue[1]<ue[2],events
closed=[i for i,e in enumerate(events) if e["kind"]=="udp_closed"]
assert ue[0]<closed[0]<a and ue[1]<closed[1]<ue[2]<closed[2],events
print("PROVIDER_EXACT_SOURCE_UDP_PASS",*udp)
print("PROVIDER_HELD_UDP_RETIRE_PASS",held[0][0],held[0][1],"native_control_closed=1 direct=0")

