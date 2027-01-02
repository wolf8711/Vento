"""Cross-check raw real Android log with independent exact host observations."""
import json,re,sys
from pathlib import Path
raw=Path(sys.argv[1]).read_text(errors="replace")
rows=[json.loads(line) for line in Path(sys.argv[2]).read_text().splitlines()]
marker=re.findall(r"SCOPED_TROJAN_ANDROID_HELD_TUN_PASS allowed1=([a-f0-9]{32}) allowed2=([a-f0-9]{32}) denied=([a-f0-9]{32}) held=([a-f0-9]{32}) retired=1 held_closed=1 exact_vpn=1 ordinary_denied=1",raw)
assert len(marker)==1, marker
a,b,denied,held=marker[0];assert len({a,b,denied,held})==4
assert not any(r.get("leaf")!="A" for r in rows),rows
assert not any(r["kind"] in ("wrong_destination","bad_request","bad_header") for r in rows),rows
requests=[r for r in rows if r["kind"]=="trojan_request"]
assert requests==[{"kind":"trojan_request","leaf":"A","port":38090}]*3,requests
payloads=[r for r in rows if r["kind"]=="tls_payload"]
assert {r["nonce"] for r in payloads}=={a,b} and len(payloads)==2,payloads
assert all(r["port"]==38090 for r in payloads),payloads
assert len([r for r in rows if r["kind"]=="trojan_accept"])==3,rows
assert [r for r in rows if r["kind"]=="held_payload"]==[{"kind":"held_payload","leaf":"A","port":38090,"nonce":held}],rows
closes=[r for r in rows if r["kind"]=="held_close"]
assert len(closes)==1 and closes[0]["nonce"]==held and closes[0]["port"]==38090 and closes[0]["result"] in ("eof","reset") and 0<=closes[0]["ms"]<12000,closes
assert len([r for r in rows if r["kind"]=="outer_tls"])==3,rows
assert len(rows)==len([r for r in rows if r["kind"] in ("trojan_accept","trojan_request","outer_tls","tls_payload","held_payload","held_close")]),rows
print("SCOPED_TROJAN_ANDROID_HELD_HOST_PASS exact_trojan_headers=3 exact_outer_tls=3 exact_inner_tls=3 exact_tls=2 held=1 native_close_ms=%d denied_member=0 direct=0 retire=1"%closes[0]["ms"])
