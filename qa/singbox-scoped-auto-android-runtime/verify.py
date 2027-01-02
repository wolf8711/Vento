"""Independent actual Android JNI/TUN and host witness, no external traffic."""
import json,re,sys,collections
from pathlib import Path
raw=Path(sys.argv[1]).read_text(errors="replace")
rows=[json.loads(line) for line in Path(sys.argv[2]).read_text().splitlines()]
marker=re.findall(r"SCOPED_AUTO_ANDROID_TUN_PASS firstA=([a-f0-9]{32}) secondB=([a-f0-9]{32}) denied1=([a-f0-9]{32}) denied2=([a-f0-9]{32}) retired=1 exact_vpn=1 ordinary_denied=1 health=2_then_1",raw)
assert len(marker)==1, marker
a,b,d1,d2=marker[0];assert len({a,b,d1,d2})==4
assert not any(r.get("leaf") not in ("A","B") for r in rows),rows
assert not any(r["kind"] in ("wrong_destination","bad_request","bad_header","direct_accept") for r in rows),rows
requests=[r for r in rows if r["kind"]=="vless_request"]
assert collections.Counter((r["leaf"],r["port"]) for r in requests)=={("A",38092):1,("B",38092):2,("A",38090):1,("B",38090):1},requests
health=[r for r in rows if r["kind"]=="health_header"]
assert collections.Counter(r["leaf"] for r in health)=={"A":1,"B":2},health
payloads=[r for r in rows if r["kind"]=="tls_payload"]
assert [(r["leaf"],r["nonce"],r["port"]) for r in payloads]==[("A",a,38090),("B",b,38090)],payloads
assert collections.Counter(r["leaf"] for r in rows if r["kind"]=="vless_accept")=={"A":2,"B":3},rows
retired=[i for i,r in enumerate(rows) if r["kind"]=="peer_retired"]
assert len(retired)==1 and rows[retired[0]]["leaf"]=="A"
health_indices=[i for i,r in enumerate(rows) if r["kind"]=="health_header"]
assert retired[0]<rows.index(payloads[0])<health_indices[-1]<rows.index(payloads[1]),rows
print("SCOPED_AUTO_ANDROID_HOST_PASS health_A=1 health_B=2 tls_A=1 tls_B=1 denied_member=0 direct=0 retire=1")
