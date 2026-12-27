import pathlib, re, subprocess, sys, time, xml.etree.ElementTree as ET
out = pathlib.Path(sys.argv[1])
pkg = "com.vento.vpn"
tile = "com.vento.vpn/.platform.VentoQuickSettingsTile"
def adb(*args, timeout=25):
    return subprocess.check_output(["adb", *args], timeout=timeout)
def shell(*args, timeout=25):
    return adb("shell", *args, timeout=timeout).decode(errors="replace").strip()
def screenshot(name):
    (out / (name+".png")).write_bytes(adb("exec-out","screencap","-p"))
def hierarchy(name):
    shell("uiautomator", "dump", "/sdcard/quicktile.xml", timeout=35)
    xml = adb("exec-out","cat","/sdcard/quicktile.xml")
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
def add_tile():
    shell("cmd","statusbar","add-tile",tile)
    # Position the actual registered tile first, on this disposable AOSP device
    # only. Commands do not click or invoke the TileService.
    shell(f"settings put secure sysui_qs_tiles 'custom({tile}),wifi,bt'")
    time.sleep(2)
def tile_click(name, expected):
    shell("input","keyevent","KEYCODE_HOME")
    # HOME and the launcher animation are asynchronous on some AOSP images.
    # Do not open the shade until the home window has had time to settle.
    time.sleep(1.5)
    shell("cmd","statusbar","expand-settings")
    attempts = 0
    def find():
        nonlocal attempts
        h=hierarchy(name)
        nodes=list(h.iter("node"))
        for n in nodes:
            desc=n.get("content-desc","")
            label=n.get("text","")
            if n.get("package")=="com.android.systemui" and "Vento" in desc and expected in desc and n.get("clickable")=="true":
                return n
        # Recover only a missing shade, never a visible tile with the wrong state.
        if not any(n.get("package")=="com.android.systemui" for n in nodes):
            if attempts == 0:
                attempts += 1
                shell("cmd","statusbar","expand-settings")
                time.sleep(1)
            elif attempts == 1:
                attempts += 1
                size=shell("wm","size")
                dims=re.findall(r"(\d+)x(\d+)",size)
                assert dims, size
                width,height=map(int,dims[-1])
                x=width//2
                for _ in range(2):
                    shell("input","swipe",str(x),"0",str(x),str(height*3//4),"450")
                    time.sleep(.6)
        return None
    n=wait("SystemUI tile with exact state "+expected,find,35)
    screenshot(name)
    click(n)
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
def forged(name,expected_active):
    before=state().copy();gen=before.get("manual_command_generation","0")
    assert tun()==expected_active
    shell("input","keyevent","KEYCODE_HOME");time.sleep(1)
    outstr=shell("am","start","-W","-n",pkg+"/.MainActivity","--es","com.vento.vpn.extra.QS_TICKET","untrusted-external-intent")
    (out/(name+"-am.txt")).write_text(outstr)
    wait("Forged intent may only open Vento",app_visible,25)
    for i in range(5):
        now=state()
        assert now.get("manual_command_generation","0")==gen,"Forged command changed generation"
        assert tun()==expected_active and (now.get("desired_connection","false")=="true")==expected_active,"Forged command changed connection"
        time.sleep(.5)
    (out/(name+"-state.txt")).write_text(str(before)+"\n"+str(state()))
    screenshot(name)
    print("FORGED_EXTERNAL_REJECT "+name+" generation="+gen,flush=True)
try:
    # Blank catalog: tile opens Vento, must not start a connection.
    add_tile()
    tile_click("tile-empty", "Отключено")
    wait("No-profile tile did not open activity",app_visible)
    assert not tun() and state().get("desired_connection","false")!="true"
    # Exact pre-existing seed uses a non-forwarding loopback SOCKS endpoint 127.0.0.1:9.
    res=shell("am","instrument","-w","-r","-e","class","com.vento.vpn.platform.VentoUpgradeTransactionTest#upgradePhase","-e","upgradePhase","seed","com.vento.vpn.test/androidx.test.runner.AndroidJUnitRunner",timeout=90)
    (out/"seed.txt").write_text(res)
    assert re.search(r"OK \(1 test\)",res),res
    shell("am","start","-n",pkg+"/.MainActivity")
    wait("Seeded activity",app_visible)
    forged("forged-off",False)
    for i in range(2):
        generation=int(state().get("manual_command_generation","0"))
        tile_click(f"tile-start-{i}", "Отключено")
        consent()
        wait("Actual manual TUN",lambda: tun() and state().get("state")=="tun_ready",35)
        assert state().get("desired_connection")=="true"
        assert int(state().get("manual_command_generation","0"))>generation
        (out/f"state-active-{i}.txt").write_text(str(state())+"\n"+shell("ip","link","show"))
        forged("forged-active-"+str(i),True)
        tile_click(f"tile-stop-{i}", "Туннель, без проверки")
        wait("Actual TUN stopped by tile",lambda: not tun() and state().get("state")=="disconnected" and state().get("desired_connection")=="false",35)
        (out/f"state-stopped-{i}.txt").write_text(str(state())+"\n"+shell("ip","link","show"))
    forged("forged-after-stop",False)
    print("SYSTEMUI_TILE_PASS empty_opens=1 real_on_off=2 false_https=0 forged_rejected=4")
finally:
    try: screenshot("final")
    except Exception: pass
