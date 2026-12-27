import pathlib,json,sys
out=pathlib.Path(sys.argv[1]);s=json.loads((out/"negative-repro-summary.json").read_text())
events=[json.loads(line) for line in (out/"peer.jsonl").read_text().splitlines()]
test_names={"www.cloudflare.com","www.google.com","example.com"}
for label,result in s.items():
 if not isinstance(result,dict) or "start_ns" not in result:continue
 a,b=result["start_ns"],result["finish_ns"]
 direct=[e for e in events if e.get("path")=="direct" and e.get("name") in test_names and a<=e.get("host_time_ns",0)<=b+100000000]
 assert not direct,"Direct test-target DNS observed: "+label+" "+str(direct)
 if result.get("closed"):
  assert not result.get("verified") and not (out/(label+"-guest-listeners.txt")).read_text().strip()
  assert not (out/(label+"-guest-listeners-after.txt")).exists() or not (out/(label+"-guest-listeners-after.txt")).read_text().strip()
 if label=="positive":
  tls=[e for e in events if e.get("path")=="internet" and e.get("peer")==39080 and e.get("sni") in test_names and a-1000000000<=e.get("start_ns",0)<=b+2000000000 and e.get("down",0)>0]
  assert result["verified"] and tls,"Native positive proof without actual controlled relay"
  print("POSITIVE_TUN_PROXY_RELAY",len(tls),flush=True)
assert s["false_verified_count"]==0 and s["strict_closed"]["finished"] and not s["strict_closed"]["verified"]
print("PINNED_ROUTE_NATIVE_PASS closed="+str(sum(1 for v in s.values() if isinstance(v,dict) and v.get("closed")))+" direct_test_dns=0 strict_negative_reject=1 positive_proxy_https=1")
