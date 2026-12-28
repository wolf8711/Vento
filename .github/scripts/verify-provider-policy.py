import pathlib,json,sys
out=pathlib.Path(sys.argv[1]);s=json.loads((out/"provider-policy-summary.json").read_text())
events=[json.loads(line) for line in (out/"peer.jsonl").read_text().splitlines()]
test_names={"www.cloudflare.com","www.google.com","example.com","www.gstatic.com"}
for label,result in s.items():
    if not isinstance(result,dict) or "start_ns" not in result:continue
    a,b=result["start_ns"],result["finish_ns"]
    direct=[e for e in events if e.get("path")=="direct" and e.get("name") in test_names and a<=e.get("host_time_ns",0)<=b+100000000]
    assert not direct,"Direct test-target DNS observed: "+label+" "+str(direct)
    if result.get("verified"):
        tls=[e for e in events if e.get("path")=="internet" and e.get("peer")==39080 and e.get("sni") in test_names and a-1000000000<=e.get("start_ns",0)<=b+2000000000 and e.get("down",0)>0]
        assert tls,label+" verified without real relay"
for name in ("manual-C-empty-policy","manual-A-ipv4-policy","auto-A-from-C"):assert s[name]["verified"]
for name in ("manual-B-direct-rule","auto-B-from-C","ambiguous"):assert not s[name]["verified"]
assert s["same_identity_guard"]["active_before"]["active_policy_source"]==s["same_identity_guard"]["active_after"]["active_policy_source"]
print("PROVIDER_POLICY_NATIVE_ROUTE_PASS source_specific=5 guard=1 ambiguous=1 direct_target_dns=0")
