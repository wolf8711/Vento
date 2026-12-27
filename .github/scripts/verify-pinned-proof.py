import pathlib,sys,json
o=pathlib.Path(sys.argv[1]);s=json.loads((o/"negative-repro-summary.json").read_text())
for i in range(3):
 k="held-"+str(i);assert s[k]["state"]["state"]=="disconnected";assert k+"_ui_recovery_ms" in s and k+"-return-home_ui_recovery_ms" in s
 print(k,"actual pending native proof cancel and Home recovery",s[k+"_ui_recovery_ms"],s[k+"-return-home_ui_recovery_ms"])
