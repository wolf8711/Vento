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
def find(label,name,seconds=25,scroll=False,enabled=False,reverse=False,provider_row=False):
    end=time.monotonic()+seconds;up=not reverse;last=None;same=0;steps=0
    while time.monotonic()<end:
        try:
            nodes=dump(name)
            if provider_row:
                # The Home hero duplicates the selected group name. Select only
                # its actual enabled row containing the provider policy caption.
                parents={child:parent for parent in nodes for child in parent}
                n=None
                for candidate in nodes:
                    if candidate.get("text")!=label:continue
                    parent=parents.get(candidate)
                    while parent is not None and parent.get("scrollable")!="true":
                        if parent.get("clickable")=="true" and parent.get("enabled")=="true":
                            if any("Резерв при подключении · по порядку" in c.get("text","") for c in parent.iter("node")):
                                n=candidate
                            break
                        parent=parents.get(parent)
                    if n is not None:break
            else:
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
        try:return "\n".join(n.text or "" for n in ET.fromstring(s) if n.get("name") in ("events",))
        except ET.ParseError:return "\n".join(html.unescape(m.group(1)) for m in re.finditer(r'<string name="(?:events)">(.*?)</string>',s,re.S))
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
import hashlib
def key(url):return hashlib.sha256(url.encode()).hexdigest()[:32]
urls={name:"vento-file://qa-policy-"+name for name in ("A","B","C")}
keys={name:key(url) for name,url in urls.items()}
path="/data/user/0/com.vento.vpn/shared_prefs/vento_subscriptions.xml"
def write_prefs(root):
    # Disposable rootable emulator only. Stop the target before replacing fixture prefs.
    shell("am","force-stop",pkg)
    info=shell("stat","-c","%u:%g","/data/user/0/com.vento.vpn/shared_prefs/vento_profiles.xml")
    tmp=out/"seed-prefs.xml";tmp.write_bytes(ET.tostring(root,encoding="utf-8",xml_declaration=True))
    adb("push",str(tmp),"/data/local/tmp/qa-policy-prefs.xml")
    shell("cp","/data/local/tmp/qa-policy-prefs.xml",path)
    shell("chown",info,path);shell("chmod","600",path);shell("restorecon",path)
    shell("rm","-f",path+".bak","/data/local/tmp/qa-policy-prefs.xml")
    shell("am","start","-W","-n",pkg+"/.MainActivity")
    time.sleep(2)
def set_pref(root,typ,name,value):
    for old in list(root):
        if old.get("name")==name:root.remove(old)
    if value is None:return
    elem=ET.SubElement(root,typ,{"name":name})
    if typ=="set":
        for v in value:ET.SubElement(elem,"string").text=v
    elif typ=="string":elem.text=str(value)
    else:elem.set("value",str(value).lower() if isinstance(value,bool) else str(value))
def seed_fallback(identities):
    root=ET.Element("map")
    url="vento-file://qa-fallback"
    k=key(url)
    order=[identities[39080],identities[39084],identities[30999]]
    groups=[
        {"tag":"priority","name":"QA-Priority","type":"fallback:ordered","members":[identities[39084],identities[39080]],
         "default":identities[39084],"member_only":order,"source_format":"JSON"},
        {"tag":"backup","name":"QA-Backup","type":"fallback:ordered","members":[identities[30999],identities[39080]],
         "default":identities[30999],"member_only":order,"source_format":"JSON"},
        {"tag":"legacy","name":"QA-Legacy","type":"fallback","members":[identities[39080]],"member_only":order}]
    set_pref(root,"set","urls",[url])
    fields={"title":"QA-Fallback-Provider","custom_title":"QA-Fallback-Provider",
            "profile_names":json.dumps({identities[p]:n for p,n in [(39080,"QA-Reachable"),(39084,"QA-Preferred"),(30999,"QA-Closed")]}),
            "provider_order":json.dumps(["@group:priority","@group:backup","@group:legacy"]),
            "groups":json.dumps(groups),"selected_profile":identities[39080]}
    for f,v in fields.items():set_pref(root,"string",f+"_"+k,v)
    set_pref(root,"set","profiles_"+k,order)
    for f,v in {"local_group":True,"auto_refresh":False,"subscription_key_migrated":True,"initial_ping_pending":False}.items():
        set_pref(root,"boolean",f+"_"+k,v)
    set_pref(root,"long","updated_"+k,1000)
    set_pref(root,"int","presentation_schema_"+k,100)
    set_pref(root,"string","home_last_selected_subscription",url);set_pref(root,"string","home_expanded_subscription",url)
    set_pref(root,"boolean","home_all_subscriptions_collapsed",False)
    write_prefs(root)
    return k
def verify_group(label,group,expected_port,expected_names,identities,source,open_servers=False):
    if open_servers:tap("Все серверы",label+"-servers",scroll=True)
    button=find(group,label+"-row",scroll=True,enabled=True,seconds=40,provider_row=True)
    before=diagnostics()
    marker="AUTO: Запуск AUTO"
    previous_start=next((line for line in reversed(before.splitlines()) if marker in line),None)
    start=time.time_ns();click(button)
    def fresh_result():
        log=diagnostics(); st=state()
        latest_start=next((line for line in reversed(log.splitlines()) if marker in line),None)
        return (latest_start is not None and latest_start!=previous_start and
                "ordered_fallback=true" in latest_start and
                "AUTO: Завершение success=true" in log.rsplit(marker,1)[-1] and
                st.get("state")=="connected" and
                st.get("active_profile_id")==identities[expected_port] and
                int(st.get("connected_at","0"))>=start//1_000_000-1000)
    wait(label+" fresh AUTO result",fresh_result,210)
    assert tun() and state().get("state")=="connected",state()
    st=state();assert st.get("active_profile_id")==identities[expected_port],st
    assert st.get("active_policy_source")==source and st.get("desired_policy_source")==source,st
    d=diagnostics().rsplit("AUTO: Запуск AUTO",1)[-1]
    assert "ordered_fallback=true" in d,d
    attempts=re.findall(r"Попытка \d+/\d+: ([^,\n]+), savedPing=",d)
    assert attempts==expected_names,(label,attempts,expected_names,d)
    assert "stage=auto_first_verified_proxy" not in d and "прокси-проверка" not in d,d
    assert re.search(r"stage=auto_tcp_scan .* completed=0",d),d
    assert "stage=https_verified" in d,d
    summary[label]={"state":st,"start_ns":start,"finish_ns":time.time_ns(),"verified":True,"port":expected_port,"attempts":attempts}
    (out/(label+"-diagnostics.txt")).write_text(d);screen(label+"-settled")
    tap("Отключить VPN",label+"-stop");wait(label+" native stop",lambda:not tun() and state().get("state")=="disconnected",30)
try:
    shell("svc","wifi","enable");shell("svc","data","disable");time.sleep(6)
    import_links(["socks5://10.0.2.2:39080#QA-Reachable"])
    cycle("positive",False)
    identity=summary["positive"]["state"]["active_profile_id"]
    assert re.fullmatch(r"socks:10\.0\.2\.2:39080:[a-zA-Z0-9_-]+",identity),identity
    suffix=identity.rsplit(":",1)[1]
    import_links(["socks5://10.0.2.2:39084#QA-Preferred","socks5://10.0.2.2:30999#QA-Closed"])
    identities={p:f"socks:10.0.2.2:{p}:{suffix}" for p in (39080,39084,30999)}
    closed_port_evidence(30999,"ordered-backup")
    source=seed_fallback(identities)
    verify_group("priority-home","QA-Priority",39084,["QA-Preferred"],identities,source)
    verify_group("backup-home","QA-Backup",39080,["QA-Closed","QA-Reachable"],identities,source)
    verify_group("priority-servers","QA-Priority",39084,["QA-Preferred"],identities,source,open_servers=True)
    print("PROVIDER_ORDERED_FALLBACK_NATIVE_PASS",flush=True)
finally:
    (out/"provider-policy-summary.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2))
    (out/"final-diagnostics.txt").write_text(diagnostics())
    try:screen("final")
    except Exception:pass
