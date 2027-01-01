import pathlib, re, subprocess, sys, time, xml.etree.ElementTree as ET
out = pathlib.Path(sys.argv[1])
pkg = "org.vento.xraylab.safety"
activity = pkg+"/org.vento.xraylab.TestActivity"
tile = pkg+"/org.vento.xraylab.XrayQuickTile"
out.mkdir(parents=True,exist_ok=True)
def adb(*args, timeout=25):
    return subprocess.check_output(["adb", *args], timeout=timeout)
def shell(*args, timeout=25):
    return adb("shell", *args, timeout=timeout).decode(errors="replace").strip()
def screenshot(name):
    (out / (name+".png")).write_bytes(adb("exec-out","screencap","-p"))
def hierarchy(name):
    shell("rm","-f","/sdcard/quicktile.xml")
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
        data = shell("run-as",pkg,"cat","shared_prefs/ui-selection.xml")
        if not data.startswith("<?xml"): return {}
        root=ET.fromstring(data)
        return {n.get("name"):n.get("value",n.text) for n in root}
    except (subprocess.CalledProcessError, ET.ParseError):
        return {}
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
    spec=f"custom({tile})"
    def specs():
        return shell("settings","get","secure","sysui_qs_tiles").split(",")
    api=int(shell("getprop","ro.build.version.sdk"))
    # API36 can overwrite an unregistered component during package/tile
    # reconciliation (single settings update in run 53088645539 was lost
    # before any tile click). Register using the platform command, wait for
    # the exact persisted custom component, then reorder only if needed.
    # Older AOSP images accepted one settings transaction and passed all
    # actual render/click checks; do not reintroduce a double rebuild there.
    if api >= 36:
        if spec not in specs():
            shell("cmd","statusbar","add-tile",tile)
        wait("Registered tile present",lambda: spec in specs(),30)
        time.sleep(2)
    if specs()[0] != spec:
        shell(f"settings put secure sysui_qs_tiles '{spec},wifi,bt'")
    wait("Registered tile positioned once",lambda: specs()[0]==spec,25)
    print(f"TILE_PLACEMENT_READY api={api} exact_first=1",flush=True)
    time.sleep(2)
def tile_click(name, expected):
    def exact_tile(h):
        return next((n for n in h.iter("node") if n.get("package")=="com.android.systemui"
                     and "Vento" in n.get("content-desc","") and expected in n.get("content-desc","")
                     and n.get("clickable")=="true"),None)
    # The initial cold-render proof has already opened the shade. On API36
    # sending HOME after that proof can asynchronously collapse NotificationShade
    # (run 53194507155 captured Launcher before any click). Reuse only the
    # freshly observed exact clickable tile; no simulated product command.
    n=None
    if name=="tile-empty":
        try:
            n=exact_tile(hierarchy(name))
        except (subprocess.SubprocessError,ET.ParseError,OSError):pass
        if n is not None:
            print("SYSTEMUI_EXACT_COLD_SHADE_REUSED",flush=True)
    if n is None:
        shell("input","keyevent","KEYCODE_HOME")
        # HOME and the launcher animation are asynchronous on some AOSP images.
        # Do not open the shade until the home window has had time to settle.
        time.sleep(1.5)
        shell("cmd","statusbar","expand-settings")
    attempts = 0
    page_swipes=0
    def find():
        nonlocal attempts,page_swipes
        h=hierarchy(name)
        nodes=list(h.iter("node"))
        exact=exact_tile(h)
        if exact is not None:return exact
        # AOSP API33 can restore page 3 after tile ordering. Navigate only when an
        # actual off-first-page indicator is observed; never accept a wrong tile state.
        for n in nodes:
            m=re.fullmatch(r"Page (\d+) of (\d+)",n.get("content-desc",""))
            if m and int(m.group(1))>1 and page_swipes<5:
                dims=re.findall(r"(\d+)x(\d+)",shell("wm","size"))
                width,height=map(int,dims[-1]);page_swipes+=1
                shell("input","swipe",str(width//5),str(height//2),str(width*4//5),str(height//2),"350")
                time.sleep(.6);return None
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
    if n is None:
        try:
            n=wait("SystemUI tile with exact state "+expected,find,35)
        except AssertionError:
            (out/(name+"-focus-failure.txt")).write_text(shell("dumpsys","window"))
            screenshot(name+"-focus-failure")
            raise
    screenshot(name)
    if name.startswith("tile-stop-"): assert tun(), "TUN vanished before stop click"
    if name.startswith("tile-start-"): assert not tun(), "TUN already active before start click"
    # Detect a physical input miss, not a rejected VPN command. If the shade
    # remains and no product Activity launch was logged, allow one more actual
    # tap on the same freshly identified state. Never retry a delivered start.
    def launches():
        return sum("START u0" in l and activity in l for l in shell("logcat","-d","-s","ActivityTaskManager:I").splitlines())
    before=launches()
    click(n)
    if name.startswith("tile-start-") or name=="tile-empty":
        time.sleep(2.5)
        if not tun() and launches()==before:
            try:
                h=hierarchy(name+"-input-check")
                same=next((x for x in h.iter("node") if x.get("package")=="com.android.systemui"
                    and x.get("content-desc","")==n.get("content-desc","") and x.get("clickable")=="true"),None)
                if same is not None and launches()==before and not tun():
                    screenshot(name+"-input-retry")
                    print("SYSTEMUI_PHYSICAL_INPUT_RETRY "+name,flush=True)
                    click(same)
            except (subprocess.SubprocessError,ET.ParseError,OSError):pass
def app_visible():
    h=hierarchy("opened")
    return any(n.get("package")==pkg for n in h.iter("node"))
def text_visible(expected):
    h=hierarchy("opened")
    return any(n.get("package")==pkg and expected in n.get("text","") for n in h.iter("node"))
def forged():
    shell("am","start","--activity-single-top","--activity-clear-top","-n",activity,"-a","org.vento.xraylab.QUICK_TILE","--es","tileTicket","fake-ticket")
    time.sleep(2)
def notification_consent(observe=False):
    if int(shell("getprop","ro.build.version.sdk"))<33:return False
    if not observe:
        focus=" ".join(line for line in shell("dumpsys","window").splitlines() if "mCurrentFocus" in line or "mFocusedApp" in line)
        if "GrantPermissionsActivity" not in focus and "permissioncontroller" not in focus:return False
    h=hierarchy("notification-consent")
    nodes=list(h.iter("node"))
    msg=" ".join(" ".join(n.get("text","") for n in nodes).split())
    if "Vento Xray TEST Safety" not in msg or "notifications" not in msg:return
    for n in nodes:
        if n.get("text")=="Allow" and "permissioncontroller" in n.get("package","") and n.get("clickable")=="true":
            screenshot("notification-consent");click(n);time.sleep(1);return True
    return False
def selection():
    s=state()
    return s.get("group")=="1" and s.get("row")=="1" and bool(s.get("snapshot"))
try:
    add_tile()
    # A cold API29 SystemUI can display a just-added custom tile before its
    # TileService has received onStartListening. The capture showed only the
    # manifest label "Vento Xray" and no Rendered log. Request one fresh bind
    # exclusively before the first click, never retry a delivered command.
    shell("cmd","statusbar","expand-settings")
    def initial_rendered():
        return "Rendered: Отключено" in shell("logcat","-d","-s","VentoXrayTile:I")
    try:
        wait("Initial custom tile rendered by app",initial_rendered,12)
    except AssertionError:
        (out/"cold-tile-before-rebind.txt").write_text(shell("dumpsys","activity","services",pkg))
        hierarchy("cold-tile-before-rebind")
        shell("cmd","statusbar","collapse")
        shell("cmd","statusbar","remove-tile",tile)
        wait("Cold tile removed",lambda: "custom("+tile+")" not in shell("settings","get","secure","sysui_qs_tiles"),15)
        add_tile()
        shell("cmd","statusbar","expand-settings")
        wait("Initial custom tile rendered after one rebind",initial_rendered,25)
    tile_click("tile-empty", "Отключено")
    wait("No-profile tile did not open activity",app_visible)
    assert not tun()
    # Remove the disposable device tile before instrumentation force-stops its
    # package; otherwise SystemUI can immediately rebind during seed teardown.
    shell("cmd","statusbar","remove-tile",tile)
    wait("Seed tile removed",lambda: "custom("+tile+")" not in shell("settings","get","secure","sysui_qs_tiles"),15)
    def finished_instrumentation_count():
        return sum("Force stopping "+pkg in line and "finished inst" in line
                   for line in shell("logcat","-d","-s","ActivityManager:I").splitlines())
    previous_finishes=finished_instrumentation_count()
    # Synthetic test package only. No live or paid provider requests.
    res=shell("am","instrument","-w","-r","-e","mode","seed",pkg+"/org.vento.xraylab.UpgradeInstrumentation",timeout=90)
    (out/"seed.log").write_text(res)
    assert "PASS UPGRADE_SEED" in res,res
    # Wait for the actual finished-instrumentation force-stop rather than
    # force-stopping a new SystemUI-bound process (observed on API29/33).
    wait("Seed instrumentation force-stop completed",lambda: finished_instrumentation_count()>previous_finishes,20)
    wait("Seed instrumented process exited",lambda: not shell(f"pidof {pkg} || true"),15)
    assert not shell(f"pidof {pkg} || true"), "Unexpected seed process before launch"
    shell("cmd","appops","set",pkg,"ACTIVATE_VPN","allow")
    opened=shell("am","start","-W","-n",activity,timeout=30)
    (out/"seed-reopen.log").write_text(opened)
    assert "Status: ok" in opened,opened
    wait("Exact saved group/row and snapshot restored",selection)
    wait("Seeded activity",app_visible)
    # API33 can create the SystemUI tile view after seed without binding the
    # service. The failed artifact showed the manifest label, no subtitle and
    # no Rendered event in the new app PID. Require a fresh render by this
    # process before the first post-seed action, not an old process log.
    seeded_pid=shell(f"pidof {pkg}").strip()
    assert seeded_pid.isdigit(), seeded_pid
    def seeded_render_count():
        lines=shell("logcat","-d","-s","VentoXrayTile:I").splitlines()
        return sum(bool(re.search(r"\b"+re.escape(seeded_pid)+r"\s+\d+\s+I\s+VentoXrayTile:\s+Rendered: Отключено",line)) for line in lines)
    baseline_render=seeded_render_count()
    add_tile()
    forged()
    assert not tun(), "Forged launch started a VPN"
    shell("cmd","statusbar","expand-settings")
    try:
        wait("Fresh post-seed app tile render",lambda: seeded_render_count()>baseline_render,12)
    except AssertionError:
        stale=hierarchy("seed-tile-before-rebind")
        # Only recover an actual unbound manifest label, never a rendered
        # contradictory state. An unexpected status still fails the test.
        shown=[node for node in stale.iter("node") if node.get("package")=="com.android.systemui"
            and "Vento Xray" in node.get("content-desc","") and node.get("clickable")=="true"]
        assert len(shown)==1 and shown[0].get("content-desc")=="Vento Xray", "Unexpected post-seed tile state"
        assert not tun() and selection(), "Seed route or catalog changed"
        (out/"seed-tile-before-rebind.txt").write_text(shell("dumpsys","activity","services",pkg))
        shell("cmd","statusbar","collapse")
        shell("cmd","statusbar","remove-tile",tile)
        wait("Seed stale tile removed",lambda: "custom("+tile+")" not in shell("settings","get","secure","sysui_qs_tiles"),15)
        assert shell(f"pidof {pkg}").strip()==seeded_pid, "App process changed during rebind"
        add_tile()
        shell("cmd","statusbar","expand-settings")
        wait("Fresh post-seed tile render after one rebind",lambda: seeded_render_count()>baseline_render,25)
        print("SYSTEMUI_POST_SEED_BIND_RECOVERY manifest_only=1 same_process=1",flush=True)
    for i in range(2):
        tile_click(f"tile-start-{i}", "Отключено")
        # API29's UIAutomator waits for an idle accessibility tree which the
        # running session timer can prevent. Inspect the real kernel route instead,
        # keep the rendered app evidence, and require the actual SystemUI label.
        consent_handled=False
        def start_ready():
            global consent_handled
            if tun() and selection():return True
            # target32 can receive the first notification prompt only on a later
            # launch, even if the previous start/stop succeeded. Handle the actual
            # displayed request during the wait, not just before opening the shade.
            if not consent_handled and notification_consent(observe=True):
                consent_handled=True
                until=time.monotonic()+5
                while time.monotonic()<until:
                    if tun() and selection():return True
                    time.sleep(.5)
                # The OS dialog interrupted the original Activity-resume command.
                # This is a new explicit real user tap, only with exact OFF state.
                if not tun():
                    tile_click(f"tile-start-{i}-after-notification","Отключено")
            return tun() and selection()
        wait("Actual manual TUN for previously selected row",start_ready,60)
        time.sleep(3)
        assert tun() and selection()
        (out/f"connectivity-active-{i}.log").write_text(shell("dumpsys","connectivity"))
        (out/f"state-active-{i}.log").write_text(str(state())+"\n"+shell("ip","link","show"))
        screenshot(f"app-active-{i}")
        forged()
        assert tun(),"Forged launch stopped a VPN"
        notification_consent()
        tile_click(f"tile-stop-{i}", "Туннель, без проверки")
        wait("Actual TUN stopped directly by tile",lambda: not tun(),35)
        (out/f"connectivity-stopped-{i}.log").write_text(shell("dumpsys","connectivity"))
        (out/f"state-stopped-{i}.log").write_text(str(state())+"\n"+shell("ip","link","show"))
        screenshot(f"shade-stopped-{i}")
        # The next cycle must see actual disconnected label. Stop is proved
        # without opening an Activity or dismissing Android's permission modal.
        assert selection()
        if i==0:
            shell("am","start","--activity-single-top","--activity-clear-top","-n",activity)
            time.sleep(1.0);notification_consent()
    print("XRAY_SYSTEMUI_TILE_PASS empty_opens=1 real_on_off=2 forged_start_stop_blocked=1 false_https=0")
finally:
    try: screenshot("final")
    except Exception: pass
