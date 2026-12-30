"""Independent host-side proof of the real stalled TLS request closing."""
import json,re,sys,time
from pathlib import Path
log=Path(sys.argv[1]).read_text()
matches=re.findall(r"SUBSCRIPTION_PAUSE_HTTPS_CANCEL_PASS nonce=([a-f0-9]{32}) ms=(\d+)",log)
assert len(matches)==1 and int(matches[0][1])<5000,matches
nonce=matches[0][0]
for _ in range(25):
    events=[json.loads(line) for line in Path(sys.argv[2]).read_text().splitlines()]
    refresh=[e for e in events if e["kind"].startswith("refresh_")]
    if len(refresh)>=2:break
    time.sleep(.2)
assert len(refresh)==2 and refresh[0]=={"kind":"refresh_prefix","nonce":nonce},refresh
assert refresh[1]["kind"]=="refresh_closed" and refresh[1]["nonce"]==nonce and refresh[1]["ms"]<6000,refresh
print("SUBSCRIPTION_PAUSE_HTTPS_PEER_CLOSED",nonce,refresh[1]["ms"])
