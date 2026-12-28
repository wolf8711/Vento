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
def seed(identity):
    root=ET.Element("map")
    set_pref(root,"set","urls",list(urls.values()))
    for index,name in enumerate(("A","B","C")):
        k=keys[name]
        for field,val in {
            "title":"QA-Provider-"+name,"custom_title":"QA-Provider-"+name,
            "profile_names":json.dumps({identity:"QA-Node-"+name}),
            "provider_order":json.dumps([identity]),
            "groups":"[]","selected_profile":identity}.items():set_pref(root,"string",field+"_"+k,val)
        set_pref(root,"set","profiles_"+k,[identity])
        for field,val in {"local_group":True,"auto_refresh":False,"subscription_key_migrated":True,"initial_ping_pending":False}.items():set_pref(root,"boolean",field+"_"+k,val)
        set_pref(root,"long","updated_"+k,1000+index)
        set_pref(root,"int","presentation_schema_"+k,100)
        policy={"A":{"dns":{"strategy":"ipv4_only"}},
                "B":{"route_rules":[{"domain":["qa-policy.invalid"],"action":"route","outbound":"direct"}]},
                "C":None}[name]
        set_pref(root,"string","runtime_policy_"+k,json.dumps(policy) if policy else "")
    set_pref(root,"string","home_last_selected_subscription",urls["C"])
    set_pref(root,"string","home_expanded_subscription",urls["C"])
    set_pref(root,"boolean","home_all_subscriptions_collapsed",False)
    write_prefs(root)
def choice(selected,expanded):
    assert not tun()
    root=prefs("vento_subscriptions")
    set_pref(root,"string","home_last_selected_subscription",urls.get(selected))
    set_pref(root,"string","home_expanded_subscription",urls[expanded])
    set_pref(root,"boolean","home_all_subscriptions_collapsed",False)
    write_prefs(root)
def settle(label,expected_source,expect_verified,started=False,start_ns=None):
    start=start_ns or time.time_ns()
    if not started:tap("Подключить VPN",label+"-start")
    vpn_consent()
    wait(label+" native TUN",lambda:tun() and state().get("active_policy_source")==keys[expected_source],35)
    if expect_verified:
        wait(label+" actual HTTPS",lambda:state().get("state")=="connected",75)
    else:
        wait(label+" proof declined",lambda:"stage=https_failed" in diagnostics().rsplit("CONNECT_TIMING stage=service_accepted",1)[-1],75)
        assert state().get("state")=="tun_ready"
    st=state(); assert st.get("active_policy_source")==keys[expected_source]
    assert st.get("active_profile_id")==identity
    assert st.get("desired_policy_source")==keys[expected_source]
    summary[label]={"state":st,"start_ns":start,"finish_ns":time.time_ns(),"verified":expect_verified,"source":expected_source}
    screen(label+"-settled");(out/(label+"-diagnostics.txt")).write_text(diagnostics())
def stop(label):
    tap("Отключить VPN",label+"-stop");wait(label+" native stop",lambda:not tun() and state().get("state")=="disconnected",30)
def auto(label,selected,expanded,verified):
    choice(selected,expanded)
    find("QA-Provider-"+expanded,label+"-provider",scroll=True,seconds=35)
    button=find("АВТО · ЭТА ПОДПИСКА",label+"-button",scroll=True,reverse=True,seconds=35)
    start=time.time_ns();click(button)
    if verified:
        settle(label,expanded,True,started=True,start_ns=start)
        wait(label+" AUTO success",lambda:"AUTO: Завершение success=true" in diagnostics().rsplit("AUTO: Запуск AUTO",1)[-1],20)
        stop(label)
    else:
        seen=False
        deadline=time.monotonic()+120
        while time.monotonic()<deadline:
            st=state();seen|=st.get("state")=="connected"
            if "AUTO: Завершение success=false" in diagnostics().rsplit("AUTO: Запуск AUTO",1)[-1] and not tun():break
            time.sleep(.5)
        else:raise AssertionError(label+" did not finish")
        assert not seen,(label,"wrong source accepted")
        d=diagnostics()
        assert "stage=service_accepted" in d.rsplit("AUTO: Запуск AUTO",1)[-1],label+" never attempted real TUN"
        summary[label]={"state":state(),"start_ns":start,"finish_ns":time.time_ns(),"verified":False,"source":expanded}
        (out/(label+"-diagnostics.txt")).write_text(d)

def lock_system():
    shell("am","start","-W","-a","android.settings.VPN_SETTINGS")
    name=find("Vento","system-vpn-list",seconds=30)
    cy=lambda n:sum(list(map(int,re.findall(r"\d+",n.get("bounds",""))))[1::2])/2
    nodes=dump("system-vpn-list")
    gears=[n for n in nodes if n.get("resource-id")=="com.android.settings:id/settings_button" or n.get("content-desc")=="Settings" or "Settings for Vento" in n.get("content-desc","")]
    assert gears,"System gear unavailable"
    click(min(gears,key=lambda n:abs(cy(n)-cy(name))))
    for label,setting,value in (("Always-on VPN","always_on_vpn_app",pkg),("Block connections without VPN","always_on_vpn_lockdown","1")):
        for i in range(5):
            if shell("settings","get","secure",setting)==value:break
            n=find(label,"lockdown-option",seconds=20);click(n)
            time.sleep(.8)
            confirm=next((x for x in dump("lockdown-confirm") if x.get("resource-id")=="android:id/button1"),None)
            if confirm is not None:click(confirm)
            time.sleep(2)
        assert shell("settings","get","secure",setting)==value,setting
    shell("am","start","-W","-n",pkg+"/.MainActivity")
    find("Android: системная блокировка VPN подтверждена","live-lockdown",seconds=40,scroll=True,reverse=True)
    screen("live-lockdown")
    wait("System-lockdown live C",lambda:state().get("active_policy_source")==keys["C"] and state().get("state")=="connected" and tun(),50)
def active_auto(label,source,expect_success):
    tap("QA-Provider-"+source,label+"-expand",scroll=True)
    button=find("АВТО · ЭТА ПОДПИСКА",label+"-button",seconds=35,scroll=True,reverse=True)
    before=state();start=time.time_ns();click(button)
    wait("Fresh AUTO process",lambda:"AUTO: Запуск AUTO" in diagnostics() and ("stage=auto_" in diagnostics().rsplit("AUTO: Запуск AUTO",1)[-1] or "AUTO: Завершение success=" in diagnostics().rsplit("AUTO: Запуск AUTO",1)[-1]),40)
    expected_source=source if expect_success else "C"
    outcome="AUTO: Завершение success="+str(expect_success).lower()
    wait(label+" outcome",lambda:outcome in diagnostics().rsplit("AUTO: Запуск AUTO",1)[-1] and state().get("active_policy_source")==keys[expected_source] and state().get("state")=="connected",145)
    after=state()
    assert after.get("active_profile_id")==identity and after.get("desired_policy_source")==keys[expected_source] and tun()
    assert int(after.get("connected_at","0"))>int(before.get("connected_at","0")),("did not establish a fresh native TUN",before,after)
    d=diagnostics().rsplit("AUTO: Запуск AUTO",1)[-1]
    if not expect_success:
        assert d.count("stage=service_accepted")>=2, "rollback never restarted exact original route"
    summary[label]={"before":before,"after":after,"start_ns":start,"finish_ns":time.time_ns(),"verified":True,"success":expect_success,"expected_source":expected_source}
    screen(label+"-settled");(out/(label+"-diagnostics.txt")).write_text(diagnostics())
try:
    shell("svc","wifi","enable");shell("svc","data","disable");time.sleep(6)
    import_links(["socks5://10.0.2.2:39080#QA-Reachable"])
    cycle("positive",False)
    identity=summary["positive"]["state"]["active_profile_id"]
    assert re.fullmatch(r"socks:10\.0\.2\.2:39080:[a-zA-Z0-9_-]+",identity)
    seed(identity);settle("manual-C","C",True)
    lock_system()
    active_auto("rollback-B-to-C","B",False)
    active_auto("switch-C-to-A","A",True)
    print("PROVIDER_POLICY_ROLLBACK_PASS",flush=True)
finally:
    (out/"provider-policy-summary.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2))
    (out/"final-diagnostics.txt").write_text(diagnostics())
    try:screen("final")
    except Exception:pass
