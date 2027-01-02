"""Cross-check raw real Android log with independent exact host observations."""
import json,re,sys
from pathlib import Path
raw=Path(sys.argv[1]).read_text(errors="replace")
rows=[json.loads(line) for line in Path(sys.argv[2]).read_text().splitlines()]
marker=re.findall(r"SCOPED_VLESS_ANDROID_TUN_PASS allowed1=([a-f0-9]{32}) allowed2=([a-f0-9]{32}) denied=([a-f0-9]{32}) retired=1 exact_vpn=1 ordinary_denied=1",raw)
assert len(marker)==1, marker
a,b,denied=marker[0];assert len({a,b,denied})==3
assert not any(r.get("leaf")!="A" for r in rows),rows
assert not any(r["kind"] in ("wrong_destination","bad_request","bad_header") for r in rows),rows
requests=[r for r in rows if r["kind"]=="vless_request"]
assert requests==[{"kind":"vless_request","leaf":"A","port":38090}]*2,requests
payloads=[r for r in rows if r["kind"]=="tls_payload"]
assert {r["nonce"] for r in payloads}=={a,b} and len(payloads)==2,payloads
assert all(r["port"]==38090 for r in payloads),payloads
assert len([r for r in rows if r["kind"]=="vless_accept"])==2,rows
print("SCOPED_VLESS_ANDROID_HOST_PASS exact_vless_headers=2 exact_tls=2 denied_member=0 direct=0 retire=1")
