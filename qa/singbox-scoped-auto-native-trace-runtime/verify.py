"""Independent actual Android JNI/TUN and host witness, no external traffic."""
import json,re,sys,collections
from pathlib import Path
raw=Path(sys.argv[1]).read_text(errors="replace")
rows=[json.loads(line) for line in Path(sys.argv[2]).read_text().splitlines()]
delay=int(sys.argv[3]);assert delay in (250,1500)
metrics=re.findall(r"SCOPED_AUTO_METRICS stage=(start|recheck) value=([^\s]+)",raw)
assert len(metrics)==2,metrics
assert [m[0] for m in metrics]==["start","recheck"],metrics
start=metrics[0][1].split(":");again=metrics[1][1].split(":")
assert start[:4]==["peer-a","true","true","false"] and len(start)==7,start
a,b,c=map(int,start[4:]);assert a>=0 and a+1<b and c==-1,start
assert again[:4]==["peer-b","false","true","false"] and len(again)==7,again
a2,b2,c2=map(int,again[4:]);assert a2==-1 and b2>=0 and c2==-1,again
marker=re.findall(r"SCOPED_AUTO_ANDROID_TUN_PASS firstA=([a-f0-9]{32}) secondB=([a-f0-9]{32}) denied1=([a-f0-9]{32}) denied2=([a-f0-9]{32}) retired=1 exact_vpn=1 ordinary_denied=1 health=2_then_1",raw)
assert len(marker)==1, marker
a,b,d1,d2=marker[0];assert len({a,b,d1,d2})==4
assert not any(r.get("leaf") not in ("A","B") for r in rows),rows
assert not any(r["kind"] in ("wrong_destination","bad_request","bad_header","direct_accept") for r in rows),rows
requests=[r for r in rows if r["kind"]=="vless_request"]
assert collections.Counter((r["leaf"],r["port"]) for r in requests)=={("A",38092):1,("B",38092):2,("A",38090):1,("B",38090):1},requests
health=[r for r in rows if r["kind"]=="health_header"]
assert collections.Counter(r["leaf"] for r in health)=={"A":1,"B":2},health
assert all(r["configured_delay_ms"]==delay and r["duration_ms"]>=delay-10 for r in health if r["leaf"]=="B"),health
assert all(r["configured_delay_ms"]==0 for r in health if r["leaf"]=="A"),health
payloads=[r for r in rows if r["kind"]=="tls_payload"]
assert [(r["leaf"],r["nonce"],r["port"]) for r in payloads]==[("A",a,38090),("B",b,38090)],payloads
assert collections.Counter(r["leaf"] for r in rows if r["kind"]=="vless_accept")=={"A":2,"B":3},rows
retired=[i for i,r in enumerate(rows) if r["kind"]=="peer_retired"]
assert len(retired)==1 and rows[retired[0]]["leaf"]=="A"
health_indices=[i for i,r in enumerate(rows) if r["kind"]=="health_header"]
assert retired[0]<rows.index(payloads[0])<health_indices[-1]<rows.index(payloads[1]),rows
print("SCOPED_AUTO_ANDROID_HOST_PASS health_A=1 health_B=2 tls_A=1 tls_B=1 denied_member=0 direct=0 retire=1")

# A green trace run must retain the actual native diagnostic events.
trace_rows=re.findall(r"SCOPED_NATIVE_TRACE stage=([^ ]+) seq=(\d+) ns=(\d+) event=([^ ]+) tag=([^ ]+) value=(-?\d+) error=([^ ]+) ctx=([^\s]+)",raw)
assert trace_rows, "missing native per-scope trace"
assert "SCOPED_NATIVE_TRACE_MISSING" not in raw
assert "dropped=0" in raw
assert {r[3] for r in trace_rows}>={"probe_start","probe_dial","probe_http","probe_done","run_start","run_end"},trace_rows
