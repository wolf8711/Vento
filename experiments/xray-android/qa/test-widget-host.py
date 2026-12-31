import pathlib, re, subprocess, sys, time, xml.etree.ElementTree as ET
out=pathlib.Path(sys.argv[1]);out.mkdir(parents=True,exist_ok=True)
pkg="org.vento.xraylab.safety"
activity=pkg+"/org.vento.xraylab.TestActivity"
host="com.vento.leakprobe/.WidgetHostActivity"
def adb(*args,timeout=25):
    return subprocess.check_output(["adb",*args],timeout=timeout)
def shell(*args,timeout=25):return adb("shell",*args,timeout=timeout).decode(errors="replace").strip()
def screenshot(name):(out/(name+".png")).write_bytes(adb("exec-out","screencap","-p"))
def hierarchy(name):
    shell("rm","-f","/sdcard/widget.xml")
    shell("uiautomator","dump","/sdcard/widget.xml",timeout=35)
    xml=adb("exec-out","cat","/sdcard/widget.xml")
    (out/(name+".xml")).write_bytes(xml)
    return ET.fromstring(xml)
def state():
    try:
        root=ET.fromstring(shell("run-as",pkg,"cat","shared_prefs/ui-selection.xml"))
        return {n.get("name"):n.get("value",n.text) for n in root}
    except (subprocess.SubprocessError,ET.ParseError):return {}
def selection():
    s=state()
    return s.get("group")=="1" and s.get("row")=="1" and bool(s.get("snapshot"))
def tun():return bool(re.search(r"(?m)^\d+: tun\d+(?:@[^:]+)?:",shell("ip","link","show")))
def wait(label,pred,seconds=40):
    until=time.monotonic()+seconds
    last=None
    while time.monotonic()<until:
        try:
            last=pred()
            if isinstance(last,ET.Element) or last:return last
        except (subprocess.SubprocessError,ET.ParseError,OSError):pass
        time.sleep(.6)
    raise AssertionError(f"{label}; last={last}; state={state()}")
def host_open(forge=False):
    args=["am","start","-n",host,"--ez","forge",str(forge).lower()]
    shell(*args);time.sleep(1.0)
def tap_node(n):
    x,y,x2,y2=map(int,re.findall(r"\d+",n.get("bounds","")))
    assert x2>x and y2>y
    shell("input","tap",str((x+x2)//2),str((y+y2)//2))
def allow_bind_prompts():
    # Bind dialogs are system UI; only grant an identified widget-add request.
    deadline=time.monotonic()+70
    accepted=0
    while time.monotonic()<deadline:
        # SystemUI can briefly have no accessibility root while the host binds.
        # Observe a fresh valid tree before approving any identified test dialog.
        try:
            h=hierarchy("bind-observed")
        except (subprocess.SubprocessError,ET.ParseError,OSError) as exc:
            print("WIDGET_BIND_TREE_NOT_READY",type(exc).__name__,flush=True)
            time.sleep(.6)
            continue
        nodes=list(h.iter("node"))
        if any(n.get("content-desc","")=="Vento Xray компактный · Отключено" for n in nodes) and any(n.get("content-desc","")=="Vento Xray панель · Отключено" for n in nodes):
            assert accepted>=1, "Expected real host consent (no shell grant)"
            return
        sysnodes=[n for n in nodes if n.get("package") in ("com.android.settings","com.android.systemui","com.google.android.settings")]
        text=" ".join(n.get("text","") for n in sysnodes).lower()
        if ("widget" in text and ("create" in text or "add" in text or "allow" in text) and ("qa widget host" in text or "vento local leak qa" in text)):
            for n in sysnodes:
                if n.get("text","").lower() in ("create","add","add widget","allow") and n.get("clickable")=="true":
                    screenshot(f"bind-consent-{accepted}")
                    tap_node(n);accepted+=1;time.sleep(2);break
        if any(n.get("text")=="BIND_FAILED" for n in nodes):raise AssertionError("System bind result unsuccessful")
        time.sleep(.6)
    raise AssertionError("Both real widgets not bound after system consent")
def notification_consent():
    if int(shell("getprop","ro.build.version.sdk"))<33:return
    focus=" ".join(line for line in shell("dumpsys","window","windows").splitlines() if "mCurrentFocus" in line or "mFocusedApp" in line)
    if "GrantPermissionsActivity" not in focus and "permissioncontroller" not in focus:return
    h=hierarchy("notification-consent")
    nodes=list(h.iter("node"))
    msg=" ".join(" ".join(n.get("text","") for n in nodes).split())
    if "Vento Xray TEST Safety" not in msg or "notifications" not in msg:return
    for n in nodes:
        if n.get("text")=="Allow" and "permissioncontroller" in n.get("package","") and n.get("clickable")=="true":
            screenshot("notification-consent")
            tap_node(n);time.sleep(1);return
def click(name,kind,expected):
    def find():
        h=hierarchy(name)
        for n in h.iter("node"):
            d=n.get("content-desc","")
            if d==f"Vento Xray {kind} · {expected}" and n.get("clickable")=="true":return n
        return None
    n=wait("Actual host RemoteViews "+kind+" "+expected,find,55)
    screenshot(name)
    tap_node(n)
def visible(name):
    return any(n.get("package")==pkg for n in hierarchy(name).iter("node"))
def forged_tile():
    shell("am","start","--activity-single-top","--activity-clear-top","-n",activity,"-a","org.vento.xraylab.QUICK_TILE","--es","tileTicket","fake-ticket")
    time.sleep(2)
try:
    host_open()
    allow_bind_prompts()
    click("empty-small","компактный","Отключено")
    wait("No-profile widget opens app",lambda:visible("empty-app"))
    assert not tun()
    # Synthetic test package only. No live or paid provider requests.
    res=shell("am","instrument","-w","-r","-e","mode","seed",pkg+"/org.vento.xraylab.UpgradeInstrumentation",timeout=90)
    (out/"seed.log").write_text(res)
    assert "PASS UPGRADE_SEED" in res,res
    # am instrument -w reports completion before ActivityManager necessarily
    # finishes killing the instrumented process (observed on API36).  Start
    # from a confirmed cold process, without clearing the seeded catalog.
    assert not tun()
    shell("am","force-stop",pkg)
    wait("Seed instrumentation process exited",lambda:not shell("sh","-c",f"'pidof {pkg} || true'"),30)
    assert state().get("group")=="1" and state().get("row")=="1"
    shell("cmd","appops","set",pkg,"ACTIVATE_VPN","allow")
    launch=shell("am","start","-W","-n",activity)
    assert "Status: ok" in launch,launch
    wait("Exact saved group/row and snapshot restored",selection)
    print("WIDGET_COLD_SEED_RESTORE_PASS",flush=True)
    wait("Seeded activity",lambda:visible("seeded-app"))
    forged_tile();assert not tun()
    host_open(True)
    wait("Independent UID private action denied",lambda:any(n.get("text")=="FORGED_ACTIVITY_BLOCKED" for n in hierarchy("forged-off").iter("node")))
    assert not tun()
    for i,kind in enumerate(("компактный","панель")):
        host_open()
        click(f"widget-start-{i}",kind,"Отключено")
        wait("Actual manual TUN for previously selected row",lambda:tun() and selection(),45)
        time.sleep(3)
        assert tun() and selection()
        (out/f"connectivity-active-{i}.log").write_text(shell("dumpsys","connectivity"))
        screenshot(f"app-active-{i}")
        forged_tile();assert tun()
        notification_consent()
        host_open(True)
        wait("Independent UID cannot stop",lambda:any(n.get("text")=="FORGED_ACTIVITY_BLOCKED" for n in hierarchy("forged-active").iter("node")))
        assert tun()
        # The real widget must label a dead fixture unverified, never HTTPS.
        host_open()
        click(f"widget-stop-{i}",kind,"Туннель, без проверки")
        wait("Actual TUN stopped by widget",lambda:not tun(),35)
        (out/f"connectivity-stopped-{i}.log").write_text(shell("dumpsys","connectivity"))
        assert selection()
        screenshot(f"host-stopped-{i}")
        # A first-use target32 notification modal may be waiting in the app task.
        if i==0:
            shell("am","start","--activity-single-top","--activity-clear-top","-n",activity)
            time.sleep(1.0);notification_consent()
    host_open()
    wait("Both widgets update disconnected",lambda:sum(n.get("content-desc","").endswith(" · Отключено") for n in hierarchy("both-stopped").iter("node"))>=2)
    print("XRAY_WIDGET_PASS small_large=2 real_on_off=2 no_profile_opens=1 forged_private_blocked=1 false_https=0")
finally:
    try:screenshot("final")
    except Exception:pass
