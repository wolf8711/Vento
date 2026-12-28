import pathlib,json,sys
out=pathlib.Path(sys.argv[1]);s=json.loads((out/"provider-policy-summary.json").read_text())
events=[json.loads(line) for line in (out/"peer.jsonl").read_text().splitlines()]
test_names={"www.cloudflare.com","www.google.com","example.com","www.gstatic.com"}
for label,port in (("priority-home",39084),("backup-home",39080),("priority-servers",39084)):
    result=s[label];assert result["verified"] and result["port"]==port
    a,b=result["start_ns"],result["finish_ns"]
    direct=[e for e in events if e.get("path")=="direct" and e.get("name") in test_names and a<=e.get("host_time_ns",0)<=b+100000000]
    assert not direct,"Direct test-target DNS observed: "+label
    tls=[e for e in events if e.get("path")=="internet" and e.get("peer")==port and e.get("sni") in test_names and a<=e.get("start_ns",0)<=b+2000000000 and e.get("down",0)>0]
    assert tls,label+" verified without real relay"
    wrong=[e for e in events if e.get("path")=="internet" and e.get("peer")!=port and e.get("sni") in test_names and a<=e.get("start_ns",0)<=b and e.get("down",0)>0]
    assert not wrong,label+" tried unrelated live peer"
print("PROVIDER_ORDERED_FALLBACK_NATIVE_PASS priority=2 failed_first=1 direct_target_dns=0")
