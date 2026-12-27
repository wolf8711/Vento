import pathlib, re, subprocess, sys, time, xml.etree.ElementTree as ET
out = pathlib.Path(sys.argv[1])
pkg = "com.vento.vpn"
def adb(*args, timeout=25):
    return subprocess.check_output(["adb", *args], timeout=timeout)
def shell(*args, timeout=25):
    return adb("shell", *args, timeout=timeout).decode(errors="replace").strip()
def screenshot(name):
    (out / (name+".png")).write_bytes(adb("exec-out","screencap","-p"))
def hierarchy(name):
    shell("uiautomator", "dump", "/sdcard/widget.xml", timeout=35)
    xml = adb("exec-out","cat","/sdcard/widget.xml")
    (out / (name+".xml")).write_bytes(xml)
    return ET.fromstring(xml)
def bounds(node):
    x,y,x2,y2 = map(int,re.findall(r"\d+",node.get("bounds","")))
    assert x2>x and y2>y
    return (x+x2)//2,(y+y2)//2
def click(node):
    x,y=bounds(node)
    shell("input","tap",str(x),str(y))
def state():
    try:
        data = shell("cat","/data/user/0/com.vento.vpn/shared_prefs/vento_vpn_status.xml")
    except subprocess.CalledProcessError:
        return {}
    if not data.startswith("<?xml"): return {}
    root=ET.fromstring(data)
    return {n.get("name"):n.get("value",n.text) for n in root}
def tun():
    return bool(re.search(r"(?m)^\d+: tun\d+(?:@[^:]+)?:",shell("ip","link","show")))
def wait(label, pred, seconds=25):
    deadline=time.monotonic()+seconds
    last=None
    while time.monotonic()<deadline:
        try:
            last=pred()
            if isinstance(last, ET.Element) or last: return last
        except (subprocess.SubprocessError, ET.ParseError, OSError): pass
        time.sleep(.5)
    raise AssertionError(f"{label}; last={last}; state={state()}")
def app_visible():
    h=hierarchy("opened")
    return any(n.get("package")==pkg for n in h.iter("node"))
def consent():
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        if state().get("desired_connection")=="true": return
        h=hierarchy("consent")
        for n in h.iter("node"):
            rid=n.get("resource-id","")
            p=n.get("package","")
            if (rid.endswith(":id/permission_allow_button") and "permissioncontroller" in p) or (rid=="android:id/button1" and p=="com.android.vpndialogs"):
                click(n); time.sleep(.5); break
        time.sleep(.5)
    raise AssertionError("Tile did not request or grant Android VPN permission")

def pin(which):
    res=shell("am","instrument","-w","-r","-e","widgetPin","true","-e","class",
        "com.vento.vpn.platform.WidgetLauncherTest#request"+which,
        "com.vento.vpn.test/androidx.test.runner.AndroidJUnitRunner",timeout=90)
    (out/("pin-"+which+".txt")).write_text(res)
    assert re.search(r"OK \(1 test\)",res),res
    def add_button():
        for n in hierarchy("pin-dialog-"+which).iter("node"):
            rid=n.get("resource-id","")
            label=n.get("text","").strip().lower()
            p=n.get("package","")
            if ("launcher" in p or p=="android") and n.get("clickable")=="true" and (
                rid.endswith(":id/add_automatically") or rid.endswith(":id/accept") or
                label in ("add automatically","add widget","add","place automatically")):
                return n
        return None
    n=wait("Launcher pin-confirmation for "+which,add_button,35)
    screenshot("pin-dialog-"+which)
    click(n)
    time.sleep(2)

def home_widget(name,expected,kind,tap=True):
    shell("input","keyevent","KEYCODE_HOME")
    time.sleep(2)
    def find():
        h=hierarchy(name)
        matches=[]
        for n in h.iter("node"):
            desc=n.get("content-desc","")
            if desc.startswith("Vento · ") and expected in desc and n.get("clickable")=="true":
                xy=list(map(int,re.findall(r"\d+",n.get("bounds",""))))
                if len(xy)==4:
                    matches.append((xy[2]-xy[0],n))
        if not matches: return None
        matches.sort(key=lambda item:item[0])
        if kind=="compact": return matches[0][1]
        if len(matches)<2: return None
        if matches[-1][0]<=matches[0][0]: return None
        return matches[-1][1]
    n=wait("Visible launcher widget "+kind+": "+expected,find,40)
    screenshot(name)
    if tap: click(n)

def tickets():
    # Synthetic widget capability metadata only. Never read or log profiles.
    data=shell("cat","/data/user/0/com.vento.vpn/shared_prefs/vento_widget_tickets.xml")
    return {n.get("name"):n.text for n in ET.fromstring(data) if n.get("name","").startswith("ticket_")}

def steady(label,expected):
    home_widget("steady-before-"+label,expected,"status",tap=False)
    before=wait("two widget tickets persisted",lambda:tickets() if len(tickets())==2 else None)
    for i in range(2):
        result=shell("am","start","-W","-n",pkg+"/.MainActivity")
        (out/("steady-launch-"+label+"-"+str(i)+".txt")).write_text(result)
        wait("Activity still responds after passive refresh",app_visible)
        home_widget("steady-refresh-"+label+"-"+str(i),expected,"status",tap=False)
    after=tickets()
    assert before==after, "A steady refresh rotated widget capabilities"
    print("STEADY_WIDGET_REFRESH_PASS "+label)

def forge(label, replay=None):
    before=state()
    saved=wait("widget capability persisted",tickets)
    widget_id=next(iter(saved)).removeprefix("ticket_")
    token="forged-external-widget"
    if replay is not None: widget_id,token=replay
    shell("am","start","-n",pkg+"/.MainActivity","-a","com.vento.vpn.action.WIDGET_CLICK",
        "--es","com.vento.vpn.extra.WIDGET_TOKEN",token,
        "--ei","com.vento.vpn.extra.WIDGET_ID",widget_id)
    time.sleep(2)
    after=state()
    assert before.get("manual_command_generation","0")==after.get("manual_command_generation","0")
    assert before.get("desired_connection","false")==after.get("desired_connection","false")
    (out/("forged-"+label+".txt")).write_text(str(after)+"\n"+shell("ip","link","show"))

try:
    pin("Compact")
    home_widget("widget-empty","Отключено","compact")
    wait("No-profile widget opens Vento",app_visible)
    assert not tun() and state().get("desired_connection","false")!="true"
    forge("empty")
    res=shell("am","instrument","-w","-r","-e","class",
        "com.vento.vpn.platform.VentoUpgradeTransactionTest#upgradePhase",
        "-e","upgradePhase","seed","com.vento.vpn.test/androidx.test.runner.AndroidJUnitRunner",timeout=90)
    (out/"seed.txt").write_text(res)
    assert re.search(r"OK \(1 test\)",res),res
    shell("am","start","-n",pkg+"/.MainActivity")
    wait("Seeded activity",app_visible)
    pin("Status")
    steady("disconnected","Отключено")
    for i,kind in enumerate(("compact","status")):
        generation=int(state().get("manual_command_generation","0"))
        previous=tickets()
        home_widget(f"widget-start-{i}","Отключено",kind)
        consent()
        wait("Actual manual TUN",lambda:tun() and state().get("state")=="tun_ready",35)
        assert state().get("desired_connection")=="true"
        assert int(state().get("manual_command_generation","0"))>generation
        (out/f"state-active-{i}.txt").write_text(str(state())+"\n"+shell("ip","link","show"))
        forge("active-"+str(i))
        for key,token in previous.items():
            forge("replay-"+str(i)+"-"+key, (key.removeprefix("ticket_"),token))
        assert tun()
        steady("active-"+str(i),"Туннель, без проверки")
        home_widget(f"widget-stop-{i}","Туннель, без проверки",kind)
        wait("Actual TUN stopped by widget",lambda:not tun() and state().get("state")=="disconnected" and state().get("desired_connection")=="false",35)
        (out/f"state-stopped-{i}.txt").write_text(str(state())+"\n"+shell("ip","link","show"))
    print("LAUNCHER_WIDGET_PASS compact=1 status=1 empty_opens=1 real_on_off=2 forged=3 old_tokens_replayed=4 steady_refresh=3 false_https=0")
finally:
    try:screenshot("final")
    except Exception:pass
