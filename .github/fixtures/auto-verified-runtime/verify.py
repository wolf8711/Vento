import json
import sys
from pathlib import Path
lines = Path(sys.argv[1]).read_text().splitlines()
rows = [json.loads(row) for row in Path(sys.argv[2]).read_text().splitlines()]
for marker in ["CA_PRESENT", "VERIFIED_WINNER iteration=0 browse=B", "VERIFIED_WINNER iteration=1 browse=C", "RETIRED_AFTER_REAL_PROOF", "STALE_WINNER_REJECTED_STOPPED_BROWSE_A", "SAME_TRANSPORT_REPLACED_AFTER_REAL_PROOF", "STALE_NETWORK_WINNER_REJECTED_STOPPED_BROWSE_A"]:
    assert sum(line.rstrip().endswith(marker) for line in lines) == 1, marker
proofs = [x for x in rows if x["event"] == "proof"]
socks = [x for x in rows if x["event"] == "socks"]
dns = [x for x in rows if x["event"] == "dns" and x["name"] == "fixture.vento.invalid" and x["qtype"] == 1 and x["answer"]]
assert len(proofs) == 4, rows
assert all(x["path"] == "/proof" and x["bytes"] > 0 and x["tls"] in ("TLSv1.2", "TLSv1.3") for x in proofs)
assert len([x for x in socks if x["target"] == 38092]) == 4, rows
assert len([x for x in socks if x["target"] == 38053]) >= 4, rows
assert len(dns) >= 4, rows
assert not any(x["listener"] != 38081 for x in socks), rows
assert not any(x["event"] == "unexpected_http" for x in rows), rows
print("PASS: two verified AUTO winners, four exact source-B HTTPS requests, new browse preserved, retired and same-transport-replaced winners rejected with TUN stopped")
