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
def manual(label,excluded=False):
    before={l for l in diagnostics().splitlines() if "stage=probe_network_bound" in l}
    start=time.monotonic();tap("Подключить VPN",label+"-start")
    vpn_consent()
    wait("Native TUN "+label,lambda:tun() and state().get("state")=="tun_ready" and state().get("desired_connection")=="true",30)
    ready=int((time.monotonic()-start)*1000)
    if excluded:
        wait("Explicit app-exclusion status",lambda:"Vento исключён" in state().get("message",""),12)
        time.sleep(.7)
        assert not ({l for l in diagnostics().splitlines() if "stage=probe_network_bound" in l}-before),"Excluded app ran a route probe"
        (out/(label+"-connectivity.txt")).write_text(shell("dumpsys","connectivity"))
    else:
        wait("Actual route probe network binding",lambda:bool({l for l in diagnostics().splitlines() if "stage=probe_network_bound" in l}-before),12)
        time.sleep(.5)
    assert tun() and state().get("state")=="tun_ready"
    (out/(label+"-state.txt")).write_text(str(state())+"\n"+shell("ip","link","show"))
    screen(label+"-active")
    stopped_at=time.monotonic();tap("Отключить VPN",label+"-stop")
    wait("Actual native stop "+label,lambda:not tun() and state().get("state")=="disconnected" and state().get("desired_connection")=="false",25)
    stop_ms=int((time.monotonic()-stopped_at)*1000)
    find("Подключить VPN",label+"-off")
    summary[label]={"ready_ms":ready,"stop_ms":stop_ms,"verified_https":False,"excluded":excluded,"bound_probe":not excluded}
def set_split():
    click(find("Настройки","split-settings",scroll=True,reverse=True,seconds=75));time.sleep(.5)
    click(find("Маршрутизация приложений","split-route-page",scroll=True,seconds=80));time.sleep(.5)
    tap("Чёрный список","split-blacklist")
    node=find("Поиск приложения или package name","split-search",scroll=True,seconds=75)
    click(node);shell("input","text",pkg);shell("input","keyevent","KEYCODE_BACK")
    click(find(pkg,"split-own-package",scroll=True,seconds=45))
    def selected():
        r=prefs("vento_app_routing")
        mode=next((x.text for x in r if x.get("name")=="mode"),None)
        packages=[x.text for s in r if s.get("name")=="packages" for x in s]
        return mode=="EXCLUDE" and pkg in packages
    wait("Router UI must persist exclusion",selected,10)
    screen("actual-routing-own-excluded")
    (out/"actual-routing-prefs.xml").write_bytes(adb("exec-out","cat","/data/user/0/com.vento.vpn/shared_prefs/vento_app_routing.xml"))
    shell("input","keyevent","KEYCODE_BACK");time.sleep(.4)
    shell("input","keyevent","KEYCODE_BACK");time.sleep(.5)
    find("Подключить VPN","split-home")
def strict_auto():
    before=diagnostics();bound_before={l for l in before.splitlines() if "stage=probe_network_bound" in l};started=time.time_ns()
    click(find("АВТО · WI-FI / LTE","strict-auto",seconds=30));time.sleep(.4)
    deadline=time.monotonic()+85;seen_tun=False;seen_verified=False;finish=False
    while time.monotonic()<deadline:
        d=diagnostics();s=state();seen_tun|=tun();seen_verified|=s.get("state")=="connected"
        current=d.rsplit("AUTO: Запуск AUTO",1)[-1]
        if d!=before and "AUTO: Завершение success=false" in current and not tun() and s.get("desired_connection","false")!="true":
            finish=True;break
        if seen_verified:break
        time.sleep(.35)
    d=diagnostics();(out/"split-auto-diagnostics.txt").write_text(d);screen("split-auto-final")
    assert finish and not seen_verified and not tun(),"Unverified/excluded AUTO did not terminate safely"
    assert not ({l for l in d.splitlines() if "stage=probe_network_bound" in l}-bound_before),"Excluded app made native route probe"
    summary["strict_auto"]={"rejected":True,"observed_tun":seen_tun,"verified_https":False,"state":state(),"start_ns":started,"finish_ns":time.time_ns()}
try:
    shell("svc","wifi","enable");shell("svc","data","disable");time.sleep(5)
    import_links(["socks5://127.0.0.1:9#QA-Closed"])
    manual("manual-1")
    set_split()
    manual("manual-excluded",True)
    # Strict AUTO sees one real reachable controlled HTTPS relay and one closed fixture.
    import_links(["socks5://10.0.2.2:39080#QA-Reachable"])
    strict_auto()
    print("EXACT_2114_LIFECYCLE_UI_PASS",flush=True)
finally:
    (out/"lifecycle-summary.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2))
    (out/"final-diagnostics.txt").write_text(diagnostics())
    try:screen("final")
    except Exception:pass
