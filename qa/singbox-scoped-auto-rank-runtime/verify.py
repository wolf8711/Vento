"""Strict actual measured-rank, provider tie, and failover independent witness."""
import collections,json,re,sys
from pathlib import Path
raw=Path(sys.argv[1]).read_text(errors="replace")
rows=[json.loads(line) for line in Path(sys.argv[2]).read_text().splitlines()]
delay=int(sys.argv[3]); mode=sys.argv[4]
assert delay in (250,1500) and mode in ("strict","measured")
metrics=re.findall(r"SCOPED_AUTO_METRICS stage=(start|recheck) value=([^\s]+)",raw)
assert len(metrics)==2 and [m[0] for m in metrics]==["start","recheck"],metrics
start=metrics[0][1].split(":");again=metrics[1][1].split(":")
assert len(start)==7 and start[1:4]==["true","true","false"]
a,b,c=map(int,start[4:]);assert a>=0 and b>=0 and c==-1
first="A" if a+1<b else "B"
if mode=="strict":assert first=="A",start
second="B" if first=="A" else "A"
assert start[0]=="peer-"+first.lower(),start
assert len(again)==7 and again[0]=="peer-"+second.lower(),again
assert again[1:4]==(["false","true","false"] if first=="A" else ["true","false","false"]),again
a2,b2,c2=map(int,again[4:])
assert c2==-1 and ((a2==-1 and b2>=0) if first=="A" else (b2==-1 and a2>=0)),again
marker=re.findall(r"SCOPED_AUTO_RANK_TUN_PASS mode=(strict|measured) firstLeaf=([AB]) first=([a-f0-9]{32}) nextLeaf=([AB]) next=([a-f0-9]{32}) denied1=([a-f0-9]{32}) denied2=([a-f0-9]{32}) retired=1 exact_vpn=1 ordinary_denied=1 health=2_then_1",raw)
assert len(marker)==1,marker
m,f,n1,s,n2,d1,d2=marker[0];assert (m,f,s)==(mode,first,second)
assert len({n1,n2,d1,d2})==4
assert not any(r.get("leaf") not in ("A","B") or r["kind"] in ("wrong_destination","bad_request","bad_header","direct_accept") for r in rows),rows
requests=[r for r in rows if r["kind"]=="vless_request"]
assert collections.Counter((r["leaf"],r["port"]) for r in requests)=={(first,38092):1,(second,38092):2,(first,38090):1,(second,38090):1},requests
health=[r for r in rows if r["kind"]=="health_header"]
assert collections.Counter(r["leaf"] for r in health)=={first:1,second:2},health
assert all(r["configured_delay_ms"]==delay and r["duration_ms"]>=delay-10 for r in health if r["leaf"]=="B"),health
assert all(r["configured_delay_ms"]==0 for r in health if r["leaf"]=="A"),health
payloads=[r for r in rows if r["kind"]=="tls_payload"]
assert [(r["leaf"],r["nonce"],r["port"]) for r in payloads]==[(first,n1,38090),(second,n2,38090)],payloads
assert collections.Counter(r["leaf"] for r in rows if r["kind"]=="vless_accept")=={first:2,second:3},rows
retired=[i for i,r in enumerate(rows) if r["kind"]=="peer_retired"]
assert len(retired)==1 and rows[retired[0]]["leaf"]==first,rows
hi=[i for i,r in enumerate(rows) if r["kind"]=="health_header"]
assert retired[0]<rows.index(payloads[0])<hi[-1]<rows.index(payloads[1]),rows
trace=re.findall(r"SCOPED_NATIVE_TRACE stage=([^ ]+) seq=(\d+) ns=(\d+) event=([^ ]+) tag=([^ ]+) value=(-?\d+) error=([^ ]+) ctx=([^\s]+)",raw)
assert trace and "SCOPED_NATIVE_TRACE_MISSING" not in raw and "dropped=0" in raw
assert {r[3] for r in trace}>={"probe_start","probe_dial","probe_http","probe_done","run_start","run_end"}
print(f"SCOPED_AUTO_RANK_HOST_PASS mode={mode} delay={delay} A_ms={a} B_ms={b} first={first} second={second} within_tolerance={int(abs(a-b)<=1)} direct=0 denied_member=0 retire=1")
