"""Verify direct socket payloads and transport measurements, not VPN readiness."""
import collections,json,re,statistics,sys
from pathlib import Path
raw=Path(sys.argv[1]).read_text()
rows=[json.loads(line) for line in Path(sys.argv[2]).read_text().splitlines()]
mode=sys.argv[3]
assert mode in ("wifi_on","wifi_off")
assert f"NET_CONTROL_PASS mode={mode} pairs=16 exact=32 no_vpn=1" in raw
assert not any(r["kind"] in ("error","bad_request") for r in rows),rows
matches=re.findall(r"NET_CONTROL_PAIR pattern=(\w+) idx=(\d+) A=([a-f0-9]{32}) B=([a-f0-9]{32}) A_connect=(\d+) B_connect=(\d+) A_first=(\d+) B_first=(\d+) A_complete=(\d+) B_complete=(\d+)",raw)
assert len(matches)==16,matches
assert len({(m[0],m[1]) for m in matches})==16
assert len({n for m in matches for n in m[2:4]})==32
assert set(m[0] for m in matches)=={"split","joined","split_nd","joined_nd"}
counter=collections.Counter()
for m in matches:
    p,idx,a,b,*times=m
    assert int(idx) in range(4)
    for leaf,n in [("A",a),("B",b)]:
        r=[x for x in rows if x.get("nonce")==n]
        assert [x["kind"] for x in r]==(["request","prefix_sent","header_send","header_sent"] if p.startswith("split") else ["request","header_send","header_sent"]),r
        assert all(x["leaf"]==leaf and x["pattern"]==p for x in r),r
        h=next(x for x in r if x["kind"]=="header_send")
        assert h["duration_ms"]>=240 if leaf=="B" else h["duration_ms"]<10,h
        counter[n]+=len(r)
assert sum(counter.values())==len(rows)
for p in ("split","joined","split_nd","joined_nd"):
    v=[tuple(map(int,m[4:])) for m in matches if m[0]==p]
    print(f"NET_CONTROL_MEDIAN mode={mode} pattern={p} A_connect={statistics.median(x[0] for x in v)} B_connect={statistics.median(x[1] for x in v)} A_first={statistics.median(x[2] for x in v)} B_first={statistics.median(x[3] for x in v)} A_complete={statistics.median(x[4] for x in v)} B_complete={statistics.median(x[5] for x in v)}")
print(f"NET_CONTROL_HOST_PASS mode={mode} pairs=16 exact=32")
