import json
import re
import sys
from pathlib import Path
lines = Path(sys.argv[1]).read_text().splitlines()
rows = [json.loads(row) for row in Path(sys.argv[2]).read_text().splitlines()]
for marker in ["CA_PRESENT", "VERIFIED_WINNER iteration=0 browse=B", "VERIFIED_WINNER iteration=1 browse=C", "RETIRED_AFTER_REAL_PROOF", "STALE_WINNER_REJECTED_STOPPED_BROWSE_A", "SAME_TRANSPORT_REPLACED_AFTER_REAL_PROOF", "STALE_NETWORK_WINNER_REJECTED_STOPPED_BROWSE_A", "VERIFIED_GROUP_ORIGINAL", "VERIFIED_GROUP_ROLLBACK_RETAINED_BROWSE_C"]:
    assert sum(line.rstrip().endswith(marker) for line in lines) == 1, marker
proofs = [x for x in rows if x["event"] == "proof"]
socks = [x for x in rows if x["event"] == "socks"]
dns = [x for x in rows if x["event"] == "dns" and x["name"] == "fixture.vento.invalid" and x["qtype"] == 1 and x["answer"]]
assert len(proofs) == 8, rows
assert all(x["path"] == "/proof" and x["bytes"] > 0 and x["tls"] in ("TLSv1.2", "TLSv1.3") for x in proofs)
assert len([x for x in socks if x["target"] == 38092]) == 8, rows
assert len([x for x in socks if x["target"] == 38053]) >= 8, rows
assert len(dns) >= 8, rows
assert all(x["listener"] in (38081, 38082) for x in socks), rows
assert any(x["listener"] == 38082 and x["target"] is None for x in socks), rows
assert all(x["listener"] == 38081 for x in socks if x["target"] is not None), rows
assert not any(x["event"] == "unexpected_http" for x in rows), rows
print("PASS: two verified AUTO winners, stale cases rejected, exact logical verified-to-verified rollback retained, six original source-B plus one nested AUTO and one manual default HTTPS proof, source-A rejected and browse C preserved")

nested=[re.search(r"NESTED_AUTO_ACTUAL_PASS nonce=([0-9a-f-]{36}) imported=2 ordered=1 rejected_first=1 verified_second=1 exact_source=1 fixture_dns=1 include_all_sorted=1$",line) for line in lines]
nested=[m.group(1) for m in nested if m]
assert len(nested)==1,nested
matches=[x for x in rows if x.get("event")=="nested_auto_catalog"]
assert [(x["nonce"],x["kind"]) for x in matches]==[(nested[0],"root"),(nested[0],"encoded"),(nested[0],"plain")],matches
assert not any(x["identifying"] for x in matches if x["kind"]!="root"),matches
last=rows.index(matches[-1])
manual=[x for x in rows if x.get("event")=="manual_default_catalog"]
assert len(manual)==3,manual
after=rows[last+1:rows.index(manual[0])]
bad=[i for i,x in enumerate(after) if x.get("event")=="socks" and x["listener"]==38082 and x["target"] is None]
good=[i for i,x in enumerate(after) if x.get("event")=="socks" and x["listener"]==38081 and x["target"]==38092]
assert bad and len(good)==1 and min(bad)<good[0],after
assert len([x for x in after if x.get("event")=="proof"])==1,after
print("NESTED_AUTO_HOST_PASS exact_catalog=3 leaf_identity_headers=0 ordered_rejected_then_verified=1 exact_proof=1 include_all_sorted=1")

selected=[re.search(r"DEFAULT_SELECTED_ACTUAL_PASS nonce=([0-9a-f-]{36}) clicked=1 selected=1 exact_source=1 real_tun=1 no_auto=1$",line) for line in lines]
selected=[m.group(1) for m in selected if m]
assert len(selected)==1,selected
assert [(x["nonce"],x["kind"]) for x in manual]==[(selected[0],"root"),(selected[0],"encoded"),(selected[0],"plain")],manual
assert not any(x["identifying"] for x in manual if x["kind"]!="root"),manual
after_manual=rows[rows.index(manual[-1])+1:]
assert len([x for x in after_manual if x.get("event")=="proof"])==1,after_manual
assert len([x for x in after_manual if x.get("event")=="socks" and x["listener"]==38081 and x["target"]==38092])==1,after_manual
assert not any(x.get("event")=="socks" and x["listener"]!=38081 for x in after_manual),after_manual
print("DEFAULT_SELECTED_HOST_PASS exact_catalog=3 leaf_identity_headers=0 exact_proof=1 bad_peer=0")
