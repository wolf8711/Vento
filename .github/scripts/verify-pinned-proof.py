import pathlib,sys,json
o=pathlib.Path(sys.argv[1]);s=json.loads((o/"negative-repro-summary.json").read_text())
for k in ["closed-"+str(i) for i in range(6)]+["positive"]+["rapid-"+str(i) for i in range(3)]:
 assert k+"_ui_recovery_ms" in s,k
 print(k,"actual Connect button visible after stop; recovery_ms",s[k+"_ui_recovery_ms"])
for k in ["closed-"+str(i) for i in range(6)]:assert not s[k]["verified"] and s[k]["proof_settled"],k
assert s["positive"]["verified"]
