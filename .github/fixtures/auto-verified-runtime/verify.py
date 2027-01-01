import json
import re
import sys
from pathlib import Path
lines = Path(sys.argv[1]).read_text().splitlines()
rows = [json.loads(row) for row in Path(sys.argv[2]).read_text().splitlines()]
for marker in ["CA_PRESENT", "PHYSICAL_WIFI_STABLE_BEFORE_AUTO", "UNSUPPORTED_SELECTOR_POLICY_PASS formats=2 blocked=8 no_tun=1 no_candidate=1 browse_preserved=1", "UNSUPPORTED_URLTEST_POLICY_PASS formats=2 blocked=8 no_tun=1 no_candidate=1 browse_preserved=1", "MALFORMED_SELECTOR_POLICY_PASS variants=2 blocked=8 no_tun=1 no_candidate=1 browse_preserved=1", "SELECTOR_LABEL_IMPORT_PASS manual=1 default=1 names=1 persisted=1", "AMBIGUOUS_SOURCE_TAG_PASS variants=2 blocked=10 no_tun=1 no_candidate=1 browse_preserved=1", "AMBIGUOUS_XRAY_SOURCE_TAG_PASS variants=4 blocked=8 no_tun=1 no_candidate=1 browse_preserved=1", "SERVICE_SYNTHETIC_SOURCE_TAG_PASS variants=4 blocked=16 no_tun=1 no_candidate=1 browse_preserved=1", "CYCLIC_SOURCE_GROUP_PASS variants=2 blocked=10 no_tun=1 no_candidate=1 browse_preserved=1", "VERIFIED_WINNER iteration=0 browse=B", "VERIFIED_WINNER iteration=1 browse=C", "RETIRED_AFTER_REAL_PROOF", "STALE_WINNER_REJECTED_STOPPED_BROWSE_A", "SAME_TRANSPORT_REPLACED_AFTER_REAL_PROOF", "STALE_NETWORK_WINNER_REJECTED_STOPPED_BROWSE_A", "PHYSICAL_WIFI_STABLE_AFTER_REPLACEMENT", "VERIFIED_GROUP_ORIGINAL", "VERIFIED_GROUP_ROLLBACK_RETAINED_BROWSE_C"]:
    assert sum(line.rstrip().endswith(marker) for line in lines) == 1, marker
proofs = [x for x in rows if x["event"] == "proof"]
socks = [x for x in rows if x["event"] == "socks"]
dns = [x for x in rows if x["event"] == "dns" and x["name"] == "fixture.vento.invalid" and x["qtype"] == 1 and x["answer"]]
assert len(proofs) == 11, rows
assert all(x["path"] == "/proof" and x["bytes"] > 0 and x["tls"] in ("TLSv1.2", "TLSv1.3") for x in proofs)
assert len([x for x in socks if x["target"] == 38092]) == 11, rows
assert len([x for x in socks if x["target"] == 38053]) >= 11, rows
assert len(dns) >= 11, rows
assert all(x["listener"] in (38081, 38082, 38084) for x in socks), rows
assert any(x["listener"] == 38082 and x["target"] is None for x in socks), rows
assert all(x["listener"] in (38081,38084) for x in socks if x["target"] is not None), rows
assert not any(x["event"] == "unexpected_http" for x in rows), rows
print("PASS: two verified AUTO winners, stale cases rejected, exact logical verified-to-verified rollback retained, six original source-B plus one nested AUTO and three explicit selector HTTPS proofs plus exact selector rollback, source-A rejected and browse C preserved")

nested=[re.search(r"NESTED_AUTO_ACTUAL_PASS nonce=([0-9a-f-]{36}) imported=2 ordered=1 rejected_first=1 verified_second=1 exact_source=1 fixture_dns=1 include_all_sorted=1$",line) for line in lines]
nested=[m.group(1) for m in nested if m]
assert len(nested)==1,nested
matches=[x for x in rows if x.get("event")=="nested_auto_catalog"]
assert [(x["nonce"],x["kind"]) for x in matches]==[(nested[0],"root"),(nested[0],"encoded"),(nested[0],"plain")],matches
assert not any(x["identifying"] for x in matches if x["kind"]!="root"),matches
last=rows.index(matches[-1])
manual_indices=[i for i,x in enumerate(rows) if x.get("event")=="manual_default_catalog"]
manual=[rows[i] for i in manual_indices]
assert len(manual)==5,manual
after=rows[last+1:manual_indices[0]]
bad=[i for i,x in enumerate(after) if x.get("event")=="socks" and x["listener"]==38082 and x["target"] is None]
good=[i for i,x in enumerate(after) if x.get("event")=="socks" and x["listener"]==38081 and x["target"]==38092]
assert bad and len(good)==1 and min(bad)<good[0],after
assert len([x for x in after if x.get("event")=="proof"])==1,after
print("NESTED_AUTO_HOST_PASS exact_catalog=3 leaf_identity_headers=0 ordered_rejected_then_verified=1 exact_proof=1 include_all_sorted=1")

selected=[re.search(r"DEFAULT_SELECTED_ACTUAL_PASS nonce=([0-9a-f-]{36}) clicked=1 selected=1 exact_source=1 real_tun=1 no_auto=1$",line) for line in lines]
selected=[m.group(1) for m in selected if m]
assert len(selected)==1,selected
assert [(x["nonce"],x["kind"]) for x in manual]==[(selected[0],x) for x in ("root","encoded","plain","root","encoded")],manual
assert [x["phase"] for x in manual if x["kind"]=="root"]==[0,1],manual
assert not any(x["identifying"] for x in manual if x["kind"]!="root"),manual
segment=rows[manual_indices[2]+1:manual_indices[3]]
assert [x["listener"] for x in segment if x.get("event")=="socks" and x["target"]==38092]==[38081,38084],segment
assert len([x for x in segment if x.get("event")=="proof"])==2,segment
assert not any(x.get("event")=="socks" and x["listener"]==38082 for x in segment),segment
# Exact root + sole leaf transfer through the selected alternative's actual
# tunnel, not through the runner's direct NAT fixture.
catalog_tun=[x for x in rows if x.get("event")=="socks" and x.get("target")==38094]
assert len(catalog_tun)==2 and all(x["listener"]==38084 for x in catalog_tun),catalog_tun
after_manual=rows[manual_indices[-1]+1:]
assert len([x for x in after_manual if x.get("event")=="proof"])==2,after_manual
# The previous D may issue only rejected unrelated 443 requests UNTIL the
# first B socket; D cannot appear again after explicit replacement begins.
replacement_start=next(i for i,x in enumerate(after_manual) if x.get("event")=="socks" and x["listener"]==38081)
before_replacement=after_manual[:replacement_start]
assert all(x.get("event")!="socks" or (
    x["listener"]==38084 and x["target"] is None and x["command"]==1 and x["port"]==443
) for x in before_replacement),before_replacement
after_replacement=after_manual[replacement_start:]
assert all(x.get("event")!="socks" or x["listener"] in (38081,38082) for x in after_replacement),after_replacement
good=[i for i,x in enumerate(after_replacement) if x.get("event")=="socks" and x["target"]==38092]
bad=[i for i,x in enumerate(after_replacement) if x.get("event")=="socks" and x["listener"]==38082]
assert len(good)==2 and all(after_replacement[i]["listener"]==38081 for i in good),after_replacement
assert bad and good[0]<min(bad)<=max(bad)<good[1],after_replacement
assert all(after_replacement[i]["target"] is None for i in bad),after_replacement
assert sum(line.rstrip().endswith("MANUAL_SELECTOR_NONCE_RETIRE_PASS previous_default=0 previous_alternative=0 replacement=1") for line in lines)==1
assert sum(line.rstrip().endswith("MANUAL_SELECTOR_ROLLBACK_PASS exact_tun=1 rejected=1 binding=1 browse_preserved=1") for line in lines)==1
print("MANUAL_SELECTOR_ROLLBACK_HOST_PASS exact=1 rejected_first=1 browse_preserved=1 old_generation_rejected=1")
shrink=[re.search(r"MANUAL_SELECTOR_SHRINK_PASS nonce=([0-9a-f-]{36}) override=1 exact_tun=3 active_preserved=1 pending=1 explicit_single=1 no_auto=1$",line) for line in lines]
assert [m.group(1) for m in shrink if m]==selected,shrink
print("DEFAULT_SELECTED_HOST_PASS exact_catalog=3 leaf_identity_headers=0 exact_proof=1 bad_peer=0")
print("MANUAL_SELECTOR_HOST_PASS default_override_replacement=3 exact_tun_catalog=2 active_preserved=1 pending_explicit=1")
