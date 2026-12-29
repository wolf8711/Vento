"""No VPN, no adb reverse, only fresh isolated emulator cellular positive controls."""
import json,re,subprocess,sys,time,uuid
from pathlib import Path
from canary_host import start_origins
d=Path(sys.argv[1]);d.mkdir(parents=True,exist_ok=True)
events=d/"events.jsonl";events.touch(exist_ok=False)
def adb(*args,timeout=60):
    return subprocess.check_output(["adb",*args],stderr=subprocess.STDOUT,text=True,timeout=timeout)
pkg="com.vento.fixture.consumer"
install=adb("install",*(["--no-streaming"] if sys.argv[2]=="29" else []),"consumer.apk")
(d/"install.txt").write_text(install)
assert "Success" in install,install
(d/"package-uid.txt").write_text(adb("shell","cmd","package","list","packages","-U",pkg))
(d/"shell-uid.txt").write_text(adb("shell","id","-u"))
plan={str(f):{kind:uuid.uuid4().hex for kind in ("TCP","UDP","DNS")} for f in (4,6)}
(d/"plan.json").write_text(json.dumps(plan))
servers=start_origins(events)
(d/"listeners.json").write_text(json.dumps([
    {"family":s.family,"leaf":s.leaf,"kind":s.kind,"sockname":s.socket.getsockname()} for s in servers
]))
try:
    time.sleep(3)
    for f,host in [(4,"10.0.2.2"),(6,"fec0::2")]:
        args=[]
        for kind,nonce in plan[str(f)].items():args+=["-e","nonce"+kind,nonce]
        result=adb("shell","am","instrument","-w","-r","-e","host",host,"-e","type","BATCH",*args,pkg+"/.CanaryInstrumentation",timeout=30)
        (d/f"batch-{f}.txt").write_text(result)
        print(f"IPv{f}\n{result}",flush=True)
    time.sleep(1.5)
finally:
    for s in servers:s.shutdown();s.server_close()
