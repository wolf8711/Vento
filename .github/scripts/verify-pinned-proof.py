import pathlib,sys,json
out=pathlib.Path(sys.argv[1]);s=json.loads((out/"negative-repro-summary.json").read_text());p=[json.loads(x) for x in (out/"peer.jsonl").read_text().splitlines() if x]
for key in ("ping_GET","ping_HEAD","active_subscription","active_subscription_cancel","unverified_subscription"):
    stage=s.get(key,{}); assert stage.get("verified"),key
    leaked=[x for x in p if stage["start_ns"]<=x.get("host_time_ns",0)<=stage["finish_ns"] and x.get("path")=="direct" and x.get("name") in ("www.cloudflare.com","example.com")]
    assert not leaked,(key,leaked)
    print(key,"PASS; direct observed relevant DNS = 0", "origin_status="+str(stage.get("origin_status","n/a")))
    if key=="ping_HEAD": print("Known origin behavior: exact product reports honest HEAD 404; not a successful ping.")
