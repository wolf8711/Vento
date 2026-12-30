import json
import sys
from pathlib import Path
lines = Path(sys.argv[1]).read_text().splitlines()
rows = [json.loads(row) for row in Path(sys.argv[2]).read_text().splitlines()]
for marker in ["CA_PRESENT", "VERIFIED_WINNER iteration=0 browse=B", "VERIFIED_WINNER iteration=1 browse=C", "RETIRED_AFTER_REAL_PROOF", "STALE_WINNER_REJECTED_STOPPED_BROWSE_A", "SAME_TRANSPORT_REPLACED_AFTER_REAL_PROOF", "STALE_NETWORK_WINNER_REJECTED_STOPPED_BROWSE_A", "VERIFIED_GROUP_ORIGINAL", "VERIFIED_GROUP_ROLLBACK_RETAINED_BROWSE_C"]:
    assert sum(line.rstrip().endswith(marker) for line in lines) == 1, marker
proofs = [x for x in rows if x["event"] == "proof"]
socks = [x for x in rows if x["event"] == "socks"]
dns = [x for x in rows if x["event"] == "dns" and x["name"] == "fixture.vento.invalid" and x["qtype"] == 1 and x["answer"]]
assert len(proofs) == 6, rows
assert all(x["path"] == "/proof" and x["bytes"] > 0 and x["tls"] in ("TLSv1.2", "TLSv1.3") for x in proofs)
assert len([x for x in socks if x["target"] == 38092]) == 6, rows
assert len([x for x in socks if x["target"] == 38053]) >= 6, rows
assert len(dns) >= 6, rows
assert all(x["listener"] in (38081, 38082) for x in socks), rows
assert any(x["listener"] == 38082 and x["target"] is None for x in socks), rows
assert all(x["listener"] == 38081 for x in socks if x["target"] is not None), rows
assert not any(x["event"] == "unexpected_http" for x in rows), rows
print("PASS: two verified AUTO winners, stale cases rejected, exact logical verified-to-verified rollback retained, six source-B HTTPS proofs, source-A rejected and browse C preserved")
