"""Exact product UI negative proof. Synthetic seeded loopback profiles only."""
import json, pathlib, re, subprocess, sys, time, xml.etree.ElementTree as ET
out=pathlib.Path(sys.argv[1]);pkg="org.vento.xraylab.safety"
activity=pkg+"/org.vento.xraylab.TestActivity"
def adb(*args,timeout=40):return subprocess.check_output(["adb",*args],stderr=subprocess.STDOUT,timeout=timeout)
def shell(*args,timeout=40):return adb("shell",*args,timeout=timeout).decode(errors="replace").strip()
def dump(name):
    shell("uiautomator","dump","/sdcard/proof-ui.xml",timeout=35)
    raw=adb("exec-out","cat","/sdcard/proof-ui.xml")
    (out/(name+".xml")).write_bytes(raw)
    return list(ET.fromstring(raw).iter("node"))
def click(label,name):
    nodes=dump(name)
    n=next(n for n in nodes if n.get("package")==pkg and n.get("text")==label and n.get("enabled")=="true")
    x,y,x2,y2=map(int,re.findall(r"\d+",n.get("bounds","")))
    assert x2>x and y2>y;shell("input","tap",str((x+x2)//2),str((y+y2)//2))
def wait(label,fn,seconds=35):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:
            v=fn()
            if v:return v
        except (subprocess.SubprocessError,ET.ParseError,StopIteration):pass
        time.sleep(.25)
    raise AssertionError(label)
def tun():return bool(re.search(r"(?m)^\d+: tun\d+(?:@[^:]+)?:",shell("ip","link","show")))
def state():
    raw=shell("run-as",pkg,"cat","shared_prefs/ui-selection.xml")
    return {n.get("name"):n.get("value",n.text) for n in ET.fromstring(raw)}
def notification(label):
    raw=shell("dumpsys","notification","--noredact")
    # Actual current NotificationRecord, not historical notification text.
    for block in raw.split("NotificationRecord(")[1:]:
        head=block.split("\n",1)[0]
        if pkg in head and re.search(r"\bid=9\b",head):
            (out/(label+"-notification.txt")).write_text(block[:16000])
            for line in block.splitlines():
                if "android.text=" in line:
                    return line.split("android.text=",1)[-1]
    return ""
def closed(label):
    lines=[]
    for path in ("/proc/net/tcp","/proc/net/tcp6"):
        lines += [l for l in shell("cat",path).splitlines()[1:] if len(l.split())>3 and l.split()[3]=="0A" and any(l.split()[1].endswith(":"+f"{port:04X}") for port in (18443,18444))]
    (out/(label+"-guest-listeners.txt")).write_text("\n".join(lines))
    assert not lines,"closed synthetic endpoint unexpectedly listening"
def marker(kind,**extra):
    row={"kind":kind,"host_time_ns":time.time_ns(),**extra}
    with (out/"windows.jsonl").open("a") as f:f.write(json.dumps(row,ensure_ascii=False)+"\n")
    print(row,flush=True)
def status(label):
    s=notification(label)
    if "HTTPS доступен" in s:return "verified"
    if "интернет недоступен / не проверен" in s:return "unverified"
    return ""
def screenshot(label):(out/(label+".png")).write_bytes(adb("exec-out","screencap","-p"))
def snapshot(label):
    for cmd in (("ip","addr"),("ip","rule","show"),("ip","route","show","table","all"),("dumpsys","connectivity")):
        (out/(label+"-"+"-".join(cmd)+".txt")).write_text(shell(*cmd))
seed=shell("am","instrument","-w","-r","-e","mode","seed",pkg+"/org.vento.xraylab.UpgradeInstrumentation",timeout=90)
(out/"seed.txt").write_text(seed);assert "PASS UPGRADE_SEED" in seed
shell("cmd","appops","set",pkg,"ACTIVATE_VPN","allow")
shell("am","start","-n",activity)
wait("Seed selection missing",lambda:state().get("group")=="1" and state().get("row")=="1" and state().get("snapshot"))
wait("UI controls missing",lambda:any(n.get("package")==pkg and n.get("text")=="Подключить" for n in dump("initial")))
# No network activity should occur during the baseline without an explicit request.
marker("baseline-start");time.sleep(12);marker("baseline-end")
# Require no proof-domain direct DNS during the immediate baseline before
# attributing later requests to the actual product action (still inspect all).
observed=[json.loads(line) for line in (out/"physical-dns.jsonl").read_text().splitlines() if line.strip()]
windows=[json.loads(line) for line in (out/"windows.jsonl").read_text().splitlines()]
begin,end=windows[-2]["host_time_ns"],windows[-1]["host_time_ns"]
print("BASELINE_PROOF_DNS="+str(sum(1 for r in observed if r["name"]=="connectivitycheck.gstatic.com" and begin<=r["host_time_ns"]<=end)),flush=True)
verified=0; settled=0
for i in range(2):
    label="closed-"+str(i);closed(label)
    marker(label+"-start")
    click("Подключить",label+"-start")
    wait("TUN did not establish",tun,35)
    marker(label+"-tun-ready");snapshot(label)
    result=wait("Background proof did not settle",lambda:status(label),45)
    marker(label+"-settled",result=result)
    screenshot(label+"-settled")
    if result=="verified":verified+=1
    settled+=1
    # This is QA cleanup, not a stop feature test. Force-stop the disposable
    # package after observing the actual service notification, then restart
    # the real UI for the second manual cycle; no guessed taps.
    shell("am","force-stop",pkg)
    wait("TUN did not stop",lambda:not tun(),30)
    marker(label+"-stop");time.sleep(1)
    shell("am","start","-n",activity)
    wait("Seed restored again",lambda:state().get("group")=="1" and state().get("row")=="1" and state().get("snapshot"))
    wait("Connect UI restored",lambda:any(n.get("package")==pkg and n.get("text")=="Подключить" for n in dump(label+"-reopen")))
closed("auto");marker("auto-start");click("AUTO","auto-start")
deadline=time.monotonic()+80;auto="pending";observed_tun=False
while time.monotonic()<deadline:
    if tun():observed_tun=True
    if status("auto")=="verified":auto="verified";break
    if observed_tun and not tun():
        time.sleep(4)
        if not tun():auto="no-verified";break
    time.sleep(.25)
marker("auto-end",result=auto,observed_tun=observed_tun);screenshot("auto-end")
if tun():
    shell("am","force-stop",pkg);wait("AUTO TUN did not stop",lambda:not tun())
print("CLOSED_PROOF_RESULT manual_settled="+str(settled)+" false_verified="+str(verified)+" auto="+auto,flush=True)
assert settled==2 and verified==0 and auto=="no-verified"
