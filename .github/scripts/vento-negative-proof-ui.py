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
def peers():
    try:return [json.loads(x) for x in (out/"peer.jsonl").read_text().splitlines() if x.strip()]
    except (OSError,ValueError):return []
def event_after(start,predicate):return any(x.get("host_time_ns",0)>=start and predicate(x) for x in peers())
def has_text(prefix,name):
    return any(x.get("text","").startswith(prefix) for x in dump(name))
def open_settings():
    tap("Настройки","settings")
def active_ping(method):
    open_settings()
    tap("Proxy "+method,"ping-mode-"+method,scroll=True)
    tap("Подробная проверка пинга","ping-page-"+method,scroll=True)
    start=time.time_ns()
    tap("Запустить "+method,"active-ping-"+method,scroll=True,enabled=True)
    expected="HTTPS OK · GET через активный VPN: HTTP 200" if method=="GET" else "HTTPS OK · HEAD через активный VPN: HTTP 204"
    wait("Active "+method+" did not produce expected real origin status",lambda:has_text(expected,"ping-result-"+method),35)
    screen("ping-result-"+method)
    wait("No actual peer TLS relay",lambda:event_after(start,lambda x:x.get("path")=="internet" and x.get("sni")==("www.cloudflare.com" if method=="GET" else "www.gstatic.com") and x.get("down",0)>0),35)
    summary["ping_"+method]={"start_ns":start,"finish_ns":time.time_ns(),"verified":True,"origin_status":200 if method=="GET" else 204}
    tap("Назад","ping-back-"+method)
    shell("input","keyevent","KEYCODE_BACK");time.sleep(.8)
def subimport():
    tap("Добавить","add-sub")
    tap("По ссылке","url-sub")
    edit=next(n for n in dump("sub-editor") if n.get("class")=="android.widget.EditText")
    click(edit);shell("input","text","https://example.com/")
    shell("input","keyevent","KEYCODE_BACK")
    start=time.time_ns()
    tap("Добавить","start-sub",enabled=True)
    return start
def verify_manual_ready(name,already_selected=False):
    # Row selection can begin in a different Activity coroutine after the click.
    if already_selected:
        end=time.monotonic()+8
        while time.monotonic()<end and state().get("desired_connection")!="true" and not tun():time.sleep(.2)
    if state().get("desired_connection")!="true" and not tun():tap("Подключить VPN",name+"-start")
    vpn_consent();wait("manual TUN",lambda:tun() and state().get("desired_connection")=="true",30)
try:
    shell("svc","wifi","enable");shell("svc","data","disable");time.sleep(5)
    import_links(["socks5://10.0.2.2:39080#QA-Reachable"])
    verify_manual_ready("positive")
    wait("verified positive",lambda:state().get("state")=="connected",50)
    summary["verified_positive"]=True
    active_ping("GET");active_ping("HEAD")
    start=subimport()
    wait("Real subscription example TLS relay",lambda:event_after(start,lambda x:x.get("path")=="internet" and x.get("sni")=="example.com" and x.get("down",0)>0),45)
    wait("Invalid example HTML must reject",lambda:"HOME_IMPORT failed" in diagnostics().rsplit("HOME_IMPORT start",1)[-1],35)
    summary["active_subscription"]={"start_ns":start,"finish_ns":time.time_ns(),"verified":True,"valid_content":False}
    screen("invalid-subscription")
    tap("Закрыть","close-invalid")
    start=subimport()
    wait("Held subscription ClientHello",lambda:event_after(start,lambda x:x.get("kind")=="held-clienthello"),25)
    tap("Закрыть","close-held")
    stop=time.time_ns();tap("Отключить VPN","stop-during-sub")
    wait("Actual stopped",lambda:not tun() and state().get("desired_connection","false")!="true",25)
    wait("In-flight held HTTPS closed after stop",lambda:event_after(stop,lambda x:x.get("kind")=="held-client-closed"),20)
    wait("Cancelled import returned error",lambda:"HOME_IMPORT failed" in diagnostics().rsplit("HOME_IMPORT start",1)[-1],20)
    summary["active_subscription_cancel"]={"start_ns":start,"stop_ns":stop,"finish_ns":time.time_ns(),"verified":True}
    import_links(["socks5://127.0.0.1:30999#QA-Closed"])
    click(find("QA-Closed","closed-select",scroll=True,reverse=True))
    verify_manual_ready("closed",already_selected=True)
    wait("closed proof settled",lambda:"stage=https_failed" in diagnostics().rsplit("stage=service_accepted",1)[-1],45)
    assert state().get("state")=="tun_ready"
    start=subimport()
    wait("Unverified tunnel fails protected subscription",lambda:"HOME_IMPORT failed" in diagnostics().rsplit("HOME_IMPORT start",1)[-1],22)
    assert not event_after(start,lambda x:x.get("sni")=="example.com")
    summary["unverified_subscription"]={"start_ns":start,"finish_ns":time.time_ns(),"verified":True}
    tap("Закрыть","close-unverified");tap("Отключить VPN","closed-stop")
    wait("Native stop",lambda:not tun(),25)
    print("PINNED_ACTIVE_CONSUMERS_COMPLETE",flush=True)
finally:
    (out/"negative-repro-summary.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2))
    (out/"final-diagnostics.txt").write_text(diagnostics())
    try:screen("final")
    except Exception:pass
