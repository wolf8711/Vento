#!/usr/bin/env python3
import collections,json,re,sys
report=open(sys.argv[1],encoding="utf-8").read()
# am instrument -r prefixes the first stream line; normalize only that exact header.
report= re.sub(r"\AINSTRUMENTATION_RESULT: stream=(?=SPLIT_PAYLOAD phase=baseline )", "", report, count=1)
assert re.search(r"^APP_FAILURES=0$",report,re.M)
assert re.search(r"^XRAY_APP_ROUTING_UI_PASS saved=6 canceled=1 live_restart=0$",report,re.M)
assert re.search(r"^XRAY_ROUTING_CORRUPT_UI_PASS cancel=1 service_rejected=1 stale_reset=1 stale_save=1 reset=1 unrelated=1 vpn_started=0$",report,re.M)
assert re.search(r"^XRAY_SPLIT_ROUTING_PASS all=1 include=2 exclude=2 live_edit=1 missing_rejected=1 no_false_https=2$",report,re.M)
expected={
 "baseline":("direct","direct"), "all":("proxy","proxy"),
 "include-self":("proxy","direct"), "live-edit":("proxy","direct"),
 "include-peer":("direct","proxy"), "exclude-self":("direct","proxy"),
 "exclude-peer":("proxy","direct"), "after-reject":("direct","direct")
}
found={}
phases=set()
for phase,a,ar,b,br in re.findall(r"^SPLIT_PAYLOAD phase=([a-z-]+) own=([0-9a-f]{32}):(direct|proxy) peer=([0-9a-f]{32}):(direct|proxy)$",report,re.M):
    assert phase not in phases and expected[phase]==(ar,br),phase
    assert a!=b and a not in found and b not in found
    phases.add(phase);found[a]=ar;found[b]=br
assert phases==set(expected),phases
events=[json.loads(line) for line in open(sys.argv[2],encoding="utf-8")]
events=[x for x in events if x["token"]!="0"*32]
counts=collections.Counter((x["token"],x["route"]) for x in events)
assert counts==collections.Counter(found.items()),(counts,found)
print("XRAY_SPLIT_HOST_EXACT_PASS phases=8 payloads=16 proxy=7 direct=9 duplicate=0 wrong_route=0")
