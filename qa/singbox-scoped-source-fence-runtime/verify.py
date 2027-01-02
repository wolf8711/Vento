"""Independent host-side source lifecycle proof, not a production authority."""
import json,re,sys,time,collections
from pathlib import Path
raw=Path(sys.argv[1]).read_text(errors="replace")
markers=re.findall(r"SCOPED_SOURCE_TUN_PASS first=([a-f0-9]{32}) second=([a-f0-9]{32}) held=([a-f0-9]{32}) denied=([a-f0-9]{32}) retirement_ms=(\d+) sibling_preserved=1 exact_source=1 native_restart_denied=1",raw)
assert len(markers)==1,markers
first,second,held,denied,elapsed=markers[0]
assert len({first,second,held,denied})==4 and int(elapsed)<=5000
for _ in range(25):
    rows=[json.loads(line) for line in Path(sys.argv[2]).read_text().splitlines()]
    if any(r["kind"]=="held_closed" and r["nonce"]==held for r in rows):break
    time.sleep(.2)
assert not any(r.get("kind") in ("direct_accept","bad_header","bad_request","held_close_failed","held_unexpected_data") for r in rows),rows
assert all(r.get("leaf") in ("A","B") for r in rows),rows
payloads=[r for r in rows if r["kind"]=="tls_payload"]
assert [(r["leaf"],r["nonce"]) for r in payloads]==[("A",first),("A",second)],payloads
held_rows=[r for r in rows if r.get("nonce")==held]
assert [r["kind"] for r in held_rows]==["held_prefix","held_closed"],held_rows
assert all(r["leaf"]=="A" for r in held_rows) and held_rows[-1]["ms"]<=5000,held_rows
assert not any(r.get("nonce")==denied for r in rows),rows
health=[r for r in rows if r["kind"]=="health"]
assert any(r["leaf"]=="A" for r in health),health
# The fixture rejects arbitrary destinations without transmitting any bytes.
# Do not hide their occurrence; record count explicitly in the result.
rejected=sum(r["kind"]=="denied_destination" for r in rows)
print(f"SCOPED_SOURCE_HOST_PASS tls_A=2 held_close=1 health={len(health)} direct=0 denied_destinations={rejected} retired=1")

# A green trace run must retain the actual native diagnostic events.
trace_rows=re.findall(r"SCOPED_NATIVE_TRACE stage=([^ ]+) seq=(\d+) ns=(\d+) event=([^ ]+) tag=([^ ]+) value=(-?\d+) error=([^ ]+) ctx=([^\s]+)",raw)
assert trace_rows, "missing native per-scope trace"
assert "SCOPED_NATIVE_TRACE_MISSING" not in raw
assert "dropped=0" in raw
assert rejected==0, rows
assert {r[3] for r in trace_rows}>={"ordered_run","ordered_launch","ordered_answer","ordered_pick","probe_done"},trace_rows

mutation=sys.argv[3]
assert mutation in ("invalidate","profile")
assert raw.count(f"SCOPED_SOURCE_FENCE_BEFORE_OWNER mutation={mutation} held_closed=1 new_denied=1 owner_waiting=1")==1
print(f"SCOPED_SOURCE_NATIVE_MUTATION_FENCE_PASS mutation={mutation} before_owner=1 exact_held_close=1 new_denied=1")
