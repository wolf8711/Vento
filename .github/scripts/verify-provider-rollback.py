import pathlib,json,sys
out=pathlib.Path(sys.argv[1]);s=json.loads((out/"provider-policy-summary.json").read_text())
events=[json.loads(line) for line in (out/"peer.jsonl").read_text().splitlines()]
test_names={"www.cloudflare.com","www.google.com","example.com","www.gstatic.com"}
for label in ("rollback-B-to-C","switch-C-to-A"):
    r=s[label];a,b=r["start_ns"],r["finish_ns"]
    assert r["before"]["connected_at"]!=r["after"]["connected_at"]
    direct=[e for e in events if e.get("path")=="direct" and e.get("name") in test_names and a<=e.get("host_time_ns",0)<=b+100000000]
    assert not direct,"Direct test-target DNS observed: "+label+" "+str(direct)
    tls=[e for e in events if e.get("path")=="internet" and e.get("peer")==39080 and e.get("sni") in test_names and a-1000000000<=e.get("start_ns",0)<=b+2000000000 and e.get("down",0)>0]
    assert tls,"Native restored/switch TLS route not observed"
assert s["rollback-B-to-C"]["success"] is False
assert s["switch-C-to-A"]["success"] is True
print("PROVIDER_POLICY_ROLLBACK_NATIVE_PASS rollback=1 switch=1 direct_target_dns=0")
