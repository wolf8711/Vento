import pathlib,re,subprocess,sys,time,json,os,html,xml.etree.ElementTree as ET
out=pathlib.Path(sys.argv[1]);pkg="com.vento.vpn";summary={}
def adb(*args,timeout=40):
    try:return subprocess.check_output(["adb",*args],stderr=subprocess.STDOUT,timeout=timeout)
    except subprocess.SubprocessError as e:raise RuntimeError("ADB operation failed: "+type(e).__name__) from None
def shell(*args,timeout=40):return adb("shell",*args,timeout=timeout).decode(errors="replace").strip()
def dump(name,save=True):
    shell("uiautomator","dump","/sdcard/regression-ui.xml",timeout=35)
    raw=adb("exec-out","cat","/sdcard/regression-ui.xml")
    nodes=list(ET.fromstring(raw).iter("node"))
    if save:(out/(name+".xml")).write_bytes(raw)
    return nodes
def screen(name):
    (out/(name+".png")).write_bytes(adb("exec-out","screencap","-p"))
def click(n):
    x,y,x2,y2=map(int,re.findall(r"\d+",n.get("bounds","")))
    assert x2>x and y2>y;shell("input","tap",str((x+x2)//2),str((y+y2)//2))
def find(label,name,seconds=25,scroll=False,enabled=False,reverse=False):
    end=time.monotonic()+seconds;up=not reverse;last=None;same=0;steps=0
    while time.monotonic()<end:
        try:
            nodes=dump(name)
            n=next((x for x in nodes if x.get("text")==label and (not enabled or x.get("enabled")=="true")),None)
            if n is None:n=next((x for x in nodes if x.get("content-desc")==label and (not enabled or x.get("enabled")=="true")),None)
            if n is not None:return n
            if any("Quickstep isn't responding" in x.get("text","") for x in nodes):
                click(next(x for x in nodes if x.get("text")=="Close app"));time.sleep(2);shell("am","start","-W","-n",pkg+"/.MainActivity")
            if scroll:
                width,height=map(int,re.findall(r"(\d+)x(\d+)",shell("wm","size"))[-1])
                signature=tuple((x.get("text"),x.get("content-desc"),x.get("bounds")) for x in nodes if x.get("text") or x.get("content-desc"))
                same=same+1 if signature==last else 0
                last=signature
                if same>=1 or steps>=16:up=not up;same=0;steps=0
                y1,y2=(height*3//4,height//3) if up else (height//3,height*3//4)
                shell("input","swipe",str(width//2),str(y1),str(width//2),str(y2),"420");steps+=1
        except (RuntimeError,ET.ParseError,StopIteration):pass
        time.sleep(.5)
    raise AssertionError("Missing UI control "+label)
def tap(label,name,scroll=False,enabled=False):
    click(find(label,name,scroll=scroll,enabled=enabled));time.sleep(.6)
def state():
    try:
        raw=adb("exec-out","cat","/data/user/0/com.vento.vpn/shared_prefs/vento_vpn_status.xml")
        return {n.get("name"):n.get("value",n.text) for n in ET.fromstring(raw)}
    except (RuntimeError,ET.ParseError):return {}
def wait(label,predicate,seconds=25):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:
            if predicate():return
        except (RuntimeError,ET.ParseError):pass
        time.sleep(.3)
    raise AssertionError(label+"; state="+str(state()))
def tun():return bool(re.search(r"(?m)^\d+: tun\d+(?:@[^:]+)?:",shell("ip","link","show")))
def diagnostics():
    try:
        raw=adb("exec-out","cat","/data/user/0/com.vento.vpn/shared_prefs/vento_diagnostics.xml")
        s=raw.decode(errors="replace")
        try:return "\n".join(n.text or "" for n in ET.fromstring(s) if n.get("name") in ("events","ui_action_events","import_events"))
        except ET.ParseError:return "\n".join(html.unescape(m.group(1)) for m in re.finditer(r'<string name="(?:events|ui_action_events|import_events)">(.*?)</string>',s,re.S))
    except RuntimeError:return ""
def prefs(name):
    root=ET.fromstring(adb("exec-out","cat","/data/user/0/com.vento.vpn/shared_prefs/"+name+".xml"))
    return root
def import_links(links):
    shell("am","start","-W","-n",pkg+"/.MainActivity")
    tap("Добавить","add")
    tap("Ручной ввод","manual-import")
    edit=next(n for n in dump("editor") if n.get("class")=="android.widget.EditText")
    click(edit)
    for i,link in enumerate(links):
        if i:shell("input","keyevent","KEYCODE_ENTER")
        shell("input","text",link)
    shell("input","keyevent","KEYCODE_BACK")
    tap("Добавить","import-confirm")
    for link in links:find(link.split("#")[-1],"imported",seconds=30,scroll=True)
def vpn_consent():
    deadline=time.monotonic()+25
    while time.monotonic()<deadline and state().get("desired_connection")!="true":
        for n in dump("vpn-consent"):
            rid=n.get("resource-id","");p=n.get("package","")
            if (rid=="android:id/button1" and p=="com.android.vpndialogs") or (rid.endswith(":id/permission_allow_button") and "permissioncontroller" in p):
                click(n);break
        time.sleep(.4)
def closed_port_evidence(port,label):
    hexport=f"{port:04X}"
    lines=[]
    for path in ("/proc/net/tcp","/proc/net/tcp6"):
        lines += [l for l in shell("cat",path).splitlines()[1:] if ":"+hexport in l.upper() and l.split()[3]=="0A"]
    (out/(label+"-guest-listeners.txt")).write_text("\n".join(lines))
    assert not lines,"Closed endpoint unexpectedly listening"
def cycle(label,closed=True,already_started=False,start_ns=None):
    if closed:closed_port_evidence(30999,label)
    before=diagnostics();start=start_ns or time.time_ns()
    if not already_started:tap("Подключить VPN",label+"-start")
    elif state().get("desired_connection")!="true" and not tun():
        # Selecting a server row usually starts immediately; if UI settings
        # disable auto-connect on selection, the normal connect button remains.
        time.sleep(1)
        if state().get("desired_connection")!="true" and not tun():tap("Подключить VPN",label+"-start")
    vpn_consent()
    wait("TUN established",lambda:tun() and state().get("desired_connection")=="true",30)
    deadline=time.monotonic()+75;final=None
    while time.monotonic()<deadline:
        d=diagnostics();s=state()
        latest=d.rsplit("CONNECT_TIMING stage=service_accepted",1)[-1]
        if "stage=https_verified" in latest or "stage=https_failed" in latest:
            if s.get("state") in ("connected","tun_ready"):
                final=s.copy();break
        time.sleep(.25)
    if final is None:final=state().copy()
    finished=time.time_ns()
    expected="QA-Closed" if closed else "QA-Reachable"
    assert final.get("active_profile_name")==expected,"Wrong actual selected profile"
    (out/(label+"-state.txt")).write_text(str(final)+"\n"+shell("ip","link","show"))
    (out/(label+"-connectivity.txt")).write_text(shell("dumpsys","connectivity"))
    (out/(label+"-diagnostics.txt")).write_text(diagnostics())
    screen(label+"-settled")
    if closed:closed_port_evidence(30999,label+"-after")
    summary[label]={"closed":closed,"state":final,"start_ns":start,"finish_ns":finished,"verified":final.get("state")=="connected","proof_settled":"stage=https_verified" in latest or "stage=https_failed" in latest}
    if tun():tap("Отключить VPN",label+"-stop")
    wait("Native stop",lambda:not tun() and state().get("desired_connection","false")!="true",25)
def strict_closed():
    start=time.time_ns();before=diagnostics()
    click(find("АВТО · WI-FI / LTE","strict-negative",seconds=30))
    deadline=time.monotonic()+80;seen_verified=False;finish=False
    while time.monotonic()<deadline:
        d=diagnostics();s=state()
        seen_verified|=s.get("state")=="connected"
        if d!=before and "AUTO: Завершение success=false" in d.rsplit("AUTO: Запуск AUTO",1)[-1] and not tun():
            finish=True;break
        if seen_verified:break
        time.sleep(.5)
    (out/"strict-negative-diagnostics.txt").write_text(diagnostics())
    summary["strict_closed"]={"verified":seen_verified,"finished":finish,"state":state(),"start_ns":start,"finish_ns":time.time_ns()}
    if tun():tap("Отключить VPN","strict-negative-stop")
def fixture_route(mode,direct=None,package_name=None):
    # Synthetic test profile only, app explicitly OFF. The actual engine reads
    # these settings on its next native start. No user files or production edits.
    assert not tun()
    shell("am","force-stop",pkg)
    root=ET.Element("map");ET.SubElement(root,"string",name="mode").text=mode
    if direct is not None:ET.SubElement(root,"string",name="direct_cidrs").text=direct
    if package_name:
        packages=ET.SubElement(root,"set",name="packages");ET.SubElement(packages,"string").text=package_name
    temp=out.parent/"lan-qa-route.xml";temp.write_bytes(ET.tostring(root,encoding="utf-8",xml_declaration=True))
    adb("push",str(temp),"/data/local/tmp/lan-qa-route.xml")
    dir="/data/user/0/com.vento.vpn/shared_prefs"
    uid=shell("stat","-c","%u",dir)
    shell("cp","/data/local/tmp/lan-qa-route.xml",dir+"/vento_app_routing.xml")
    shell("chown",uid+":"+uid,dir+"/vento_app_routing.xml")
    shell("chmod","600",dir+"/vento_app_routing.xml")
    shell("restorecon",dir+"/vento_app_routing.xml")
    shell("rm","-f",dir+"/vento_app_routing.xml.bak","/data/local/tmp/lan-qa-route.xml")
    temp.unlink(missing_ok=True)
    shell("am","start","-W","-n",pkg+"/.MainActivity")

try:
    shell("svc","wifi","enable");shell("svc","data","disable");time.sleep(5)
    import_links(["socks5://127.0.0.1:30999#QA-Closed"])
    fixture_route("ALL","172.19.0.2/32\\nfdfe:dcba:9876::2/128".replace("\\n","\n"))
    raw=adb("exec-out","cat","/data/user/0/com.vento.vpn/shared_prefs/vento_app_routing.xml")
    (out/"actual-routing-prefs.xml").write_bytes(raw)
    assert ET.fromstring(raw).find("string[@name='direct_cidrs']").text=="172.19.0.2/32\nfdfe:dcba:9876::2/128"
    cycle("closed-virtual-dns")
    assert not summary["closed-virtual-dns"]["verified"]
    import_links(["socks5://10.0.2.2:39080#QA-Reachable"])
    positive_start=time.time_ns();click(find("QA-Reachable","select-positive",scroll=True,reverse=True,seconds=50))
    cycle("positive-virtual-dns",False,already_started=True,start_ns=positive_start)
    print("VIRTUAL_RESOLVER_DIRECT_RULE_AUDIT_COMPLETE",flush=True)
finally:
    (out/"negative-repro-summary.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2))
    (out/"final-diagnostics.txt").write_text(diagnostics())
    try:screen("final")
    except Exception:pass
