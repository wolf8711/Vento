"""Prove the independent APK really runs as its own UID and physically reaches
all IPv4 canaries before any VPN is enabled. No lockdown test in this job."""
import json,re,subprocess,sys,uuid,time
from pathlib import Path
from canary_host import start_origins

out=Path(sys.argv[1])
out.mkdir(parents=True,exist_ok=True)
events=out/"events.jsonl"
assert not events.exists(),"fresh evidence directory required"
def adb(*args,timeout=60):
    return subprocess.check_output(["adb",*args],stderr=subprocess.STDOUT,text=True,timeout=timeout)
print(adb("install","consumer.apk"),flush=True)
package="com.vento.fixture.consumer"
package_uid=adb("shell","cmd","package","list","packages","-U",package)
(out/"package-uid.txt").write_text(package_uid)
match=re.search(r"package:com\.vento\.fixture\.consumer uid:(\d+)",package_uid)
assert match,package_uid
uid=int(match.group(1));assert uid>=10000
assert uid!=int(adb("shell","id","-u").strip())
events.touch(exist_ok=False)
servers=start_origins(events)
# Capture which sockets were actually bound without sending a canary or
# adding a fake TCP accept to the independent oracle.
(out/"listeners.json").write_text(json.dumps([
    {"family":s.family,"leaf":s.leaf,"kind":s.kind,"sockname":s.socket.getsockname()}
    for s in servers],indent=2)+"\n")
expected=set()
failures=[]
# Allow package install and UID policy publication to settle in this disposable emulator.
time.sleep(3)
try:
    kinds=["TCP","UDP","DNS"]
    nonces={kind:uuid.uuid4().hex for kind in kinds}
    expected=set(nonces.items())
    args=[]
    for kind in kinds:args.extend(["-e","nonce"+kind,nonces[kind]])
    result=adb("shell","am","instrument","-w","-r","-e","host","10.0.2.2",
               "-e","type","BATCH",*args,package+"/.CanaryInstrumentation",timeout=30)
    (out/"BATCH.txt").write_text(result)
    print(result,flush=True)
    assert re.search(r"^INSTRUMENTATION_RESULT: pid=\d+\s*$",result,re.M),result
    for kind in kinds:
        for k,v in {"uid":str(uid),"status":"OK","origin":"DIRECT","nonce":nonces[kind],"type":kind,"host":"10.0.2.2"}.items():
            if not re.search(r"^INSTRUMENTATION_RESULT: "+kind+"_"+k+"="+re.escape(v)+r"\s*$",result,re.M):
                failures.append((kind,k,v))
    if "INSTRUMENTATION_CODE: -1" not in result: failures.append(("batch","instrumentation-code"))
finally:
    for server in servers:
        server.shutdown();server.server_close()
records=[json.loads(line) for line in events.read_text().splitlines()]
assert not failures, (failures,records)
assert len(records)==6,records
assert all(r["leaf"]=="DIRECT" and r["family"]==4 for r in records),records
actual=[(r["type"],r["nonce"]) for r in records if r["event"]=="nonce"]
assert set(actual)==expected and len(actual)==3,records
assert len([r for r in records if r["event"]=="tcp-accept"])==1
assert len([r for r in records if r["event"]=="datagram"])==2
print("INDEPENDENT_CONSUMER_BASELINE_PASS uid="+str(uid)+" IPv4 TCP UDP raw-DNS")
