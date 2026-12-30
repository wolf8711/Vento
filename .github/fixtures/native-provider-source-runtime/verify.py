"""Verify one exact TUN payload with independent controlled peer evidence."""
import json,re,sys
from pathlib import Path
log=Path(sys.argv[1]).read_text()
events=[json.loads(line) for line in Path(sys.argv[2]).read_text().splitlines()]
assert "PROVIDER_RUNTIME_CA_PRESENT" in log
assert "PROVIDER_RUNTIME_ACTIVE source_exact=true no_single_authority=true" in log
assert "PROVIDER_RUNTIME_RETIRED refresh=true lockdown=true no_fallback=true" in log
assert "PROVIDER_RUNTIME_PASS" in log
w=re.findall(r"PROVIDER_RUNTIME_PAYLOAD nonce=([a-f0-9]{32}) peer=([AB]) exact_terminal=true",log)
assert len(w)==1,w
nonce,leaf=w[0]
payload=[e for e in events if e["kind"]=="payload"]
assert payload==[{"kind":"payload","leaf":leaf,"nonce":nonce}],payload
assert any(e["kind"]=="socks" and e["port"]==38091 and e["leaf"]==leaf for e in events)
assert any(e["kind"]=="health" and e["leaf"] in ("A","B") for e in events),events
assert not any(e.get("leaf")=="DIRECT" for e in events),events
print("PROVIDER_EXACT_SOURCE_RUNTIME_PASS",nonce,leaf)
