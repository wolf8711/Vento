import pathlib,re,subprocess,sys,time,json,threading,html,xml.etree.ElementTree as ET
out=pathlib.Path(sys.argv[1])
pkg="com.vento.vpn"
probe_pkg="com.vento.leakprobe"
summary={}
def adb(*args,timeout=45):
    return subprocess.check_output(["adb",*args],stderr=subprocess.STDOUT,timeout=timeout)
def shell(*args,timeout=45):return adb("shell",*args,timeout=timeout).decode(errors="replace").strip()
def dump(name):
    shell("uiautomator","dump","/sdcard/mobile-qa.xml",timeout=35)
    raw=adb("exec-out","cat","/sdcard/mobile-qa.xml");(out/(name+".xml")).write_bytes(raw)
    return list(ET.fromstring(raw).iter("node"))
def screen(name):(out/(name+".png")).write_bytes(adb("exec-out","screencap","-p"))
def click(n):
    x,y,x2,y2=map(int,re.findall(r"\d+",n.get("bounds","")))
    assert x2>x and y2>y
    shell("input","tap",str((x+x2)//2),str((y+y2)//2))
def find(label,name,seconds=25):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        try:
            nodes=dump(name)
            n=next((x for x in nodes if x.get("text")==label),None)
            if n is None:n=next((x for x in nodes if x.get("content-desc")==label),None)
            if n is not None:return n
            # Only recover a verified OS launcher ANR, never the Vento app.
            if any("Quickstep isn't responding" in x.get("text","") for x in nodes):
                screen("quickstep-anr-"+name)
                close=next(x for x in nodes if x.get("text")=="Close app")
                click(close);time.sleep(2);shell("am","start","-W","-n",pkg+"/.MainActivity")
        except (subprocess.SubprocessError,ET.ParseError,StopIteration):pass
        time.sleep(.6)
    raise AssertionError("Missing UI control "+label)
def tap(label,name,seconds=25):
    n=find(label,name,seconds);screen(name);click(n);time.sleep(.6)
def state():
    try:
        s=shell("cat","/data/user/0/com.vento.vpn/shared_prefs/vento_vpn_status.xml")
        if not s.startswith("<?xml"):return {}
        return {n.get("name"):n.get("value",n.text) for n in ET.fromstring(s)}
    except (subprocess.SubprocessError,ET.ParseError):return {}
def diagnostics():
    # Journal may contain native control characters; preserve exact synthetic
    # fixture XML and extract text from named redacted fields if XML parser rejects.
    try:
        raw=adb("exec-out","cat","/data/user/0/com.vento.vpn/shared_prefs/vento_diagnostics.xml")
        (out/"latest-diagnostics.xml").write_bytes(raw)
        s=raw.decode(errors="replace")
        try:return "\n".join(n.text or "" for n in ET.fromstring(s) if n.get("name") in ("events","ui_action_events","import_events"))
        except ET.ParseError:
            return "\n".join(html.unescape(m.group(1)) for m in re.finditer(r'<string name="(?:events|ui_action_events|import_events)">(.*?)</string>',s,re.S))
    except subprocess.SubprocessError:return ""
def tun():return bool(re.search(r"(?m)^\d+: tun\d+(?:@[^:]+)?:",shell("ip","link","show")))
def wait(label,predicate,seconds=30):
    end=time.monotonic()+seconds;last=None
    while time.monotonic()<end:
        try:
            last=predicate()
            if last:return last
        except (subprocess.SubprocessError,ET.ParseError):pass
        time.sleep(.35)
    raise AssertionError(f"{label}; last={last}; state={state()}")
def logs():return shell("logcat","-d","-s","VentoLeakClient:I",timeout=25)
def transport(mode,label,seconds=60):
    # Independent UID asks actual Android public ConnectivityManager APIs.
    deadline=time.monotonic()+seconds;attempt=0;last=[]
    while time.monotonic()<deadline:
        attempt+=1;phase=f"net-{label}-{attempt}"
        shell("am","broadcast","-f","0x20","--receiver-foreground","-n",probe_pkg+"/.ProbeReceiver",
            "--es","phase",phase,"--ez","networkOnly","true")
        last=[l for l in logs().splitlines() if f"TRANSPORT phase={phase} " in l]
        expected=" wifi=true " if mode=="wifi" else " cell=true "
        opposite=" cell=true " if mode=="wifi" else " wifi=true "
        physical=[l for l in last if " vpn=false " in l and " internet=true " in l]
        if any(expected in l for l in physical) and not any(opposite in l for l in physical):
            (out/(label+"-actual-transports.txt")).write_text("\n".join(last))
            (out/(label+"-connectivity.txt")).write_text(shell("dumpsys","connectivity"))
            (out/(label+"-interfaces.txt")).write_text(shell("ip","addr"))
            (out/(label+"-telephony.txt")).write_text(shell("dumpsys","telephony.registry"))
            summary[label]={"transport":mode,"observed":physical,"host_monotonic_ns":time.monotonic_ns()}
            print("PHYSICAL_TRANSPORT_PASS",label,mode,physical,flush=True)
            return
        time.sleep(2)
    (out/(label+"-actual-transports.txt")).write_text("\n".join(last))
    raise AssertionError("Expected exclusive actual physical Internet transport "+mode+" got "+str(last))
def mode(m,label):
    if m=="wifi":
        shell("svc","wifi","enable");time.sleep(.6);shell("svc","data","disable")
    else:
        shell("svc","data","enable");time.sleep(.6);shell("svc","wifi","disable")
        # This is virtual radio bandwidth, not a physical operator/tower.
        for args in [("network","speed","lte"),("network","delay","none"),("gsm","data","home")]:
            try:
                result=adb("emu",*args).decode(errors="replace").strip()
                (out/(label+"-emu-"+"-".join(args)+".txt")).write_text(result)
            except subprocess.SubprocessError:pass
    transport(m,label)
def probe(phase,port,duration=1800,public=True):
    started=time.time_ns()
    res=shell("am","broadcast","-f","0x20","--receiver-foreground","-n",probe_pkg+"/.ProbeReceiver",
        "--es","phase",phase,"--ei","port",str(port),"--ei","duration",str(duration),
        "--ez","publicHttps","true" if public else "false",timeout=30)
    assert "Broadcast completed" in res,res
    (out/(phase+"-broadcast.txt")).write_text(res)
    tagged=[l for l in logs().splitlines() if f"phase={phase} " in l]
    (out/(phase+"-independent.txt")).write_text("\n".join(tagged))
    assert any("BEGIN phase=" in l for l in tagged) and any("END phase=" in l for l in tagged)
    summary[phase]={"host_started_ns":started,"host_finished_ns":time.time_ns(),
        "state":state(),"https":[l for l in tagged if " kind=publichttps " in l],"https4":[l for l in tagged if " kind=publichttps4 " in l],"dns":[l for l in tagged if " kind=publicdns " in l],
        "udp4_replied":any(" kind=udp4 " in l and "reply=PROXY" in l for l in tagged),"dns4_replied":any(" kind=dns4 " in l and "dns-reply" in l for l in tagged)}
    print("INDEPENDENT_PROBE_FINISHED",phase,summary[phase]["https"][-1:] or "local markers","ipv4",summary[phase]["https4"][-1:],"udp4",summary[phase]["udp4_replied"],flush=True)
def handover(phase,port,destination):
    errors=[];done=threading.Event()
    def run():
        try:
            while not done.is_set():probe(phase,port,6000,False)
        except Exception as e:errors.append(str(e))
    worker=threading.Thread(target=run,daemon=True);worker.start()
    try:
        time.sleep(.5);mode(destination,phase+"-mode")
        wait("TUN post radio change",lambda:tun() and state().get("state") in ("connected","tun_ready"),35)
    finally:
        done.set();worker.join(25)
    assert not worker.is_alive() and not errors,errors
    (out/(phase+"-status-after.txt")).write_text(str(state())+"\n"+shell("ip","link","show"))
def post_switch_probe(label,port,recovery_ports,physical_phase):
    probe(label,port,2400)
    initial=summary[label]
    def good(sample):
        return sample["udp4_replied"] and sample["dns4_replied"] and any(" vpn=true " in l and re.search(r"http=2\d\d bytes=[1-9]",l) for l in sample["https4"])
    recovered=good(initial)
    recovery=None
    for attempt,rport in enumerate(recovery_ports,1):
        if recovered:break
        phase=label+"-recovery"+str(attempt)
        time.sleep(2);probe(phase,rport,2400)
        if good(summary[phase]):
            recovered=True;recovery=phase
    summary[label+"-recovery"]={"initial_udp4":initial["udp4_replied"],"initial_dns4":initial["dns4_replied"],
       "initial_https4":initial["https4"],"recovered":recovered,"recovery_phase":recovery,
       "elapsed_ms_from_observed_physical":round((time.monotonic_ns()-summary[physical_phase]["host_monotonic_ns"])/1000000)}
    print("HANDOVER_RECOVERY",label,summary[label+"-recovery"],flush=True)
def import_profiles():
    shell("am","start","-W","-n",pkg+"/.MainActivity")
    tap("Добавить","add")
    tap("Ручной ввод","manual-import")
    nodes=dump("manual-editor")
    edit=next(n for n in nodes if n.get("class")=="android.widget.EditText")
    click(edit)
    shell("input","text","socks5://10.0.2.2:39080#QA-WIFI")
    shell("input","keyevent","KEYCODE_ENTER")
    shell("input","text","socks5://10.0.2.2:39084#QA-LTE")
    shell("input","keyevent","KEYCODE_BACK")
    screen("entered-profiles")
    tap("Добавить","confirm-import")
    wait("Real UI import of two controlled peers",lambda:"HOME_IMPORT ui_applied" in diagnostics(),25)
    (out/"import-diagnostics.txt").write_text(diagnostics())
    # Only the disposable fixture store; do not dump links or credential fields.
    wait("Both imported profile names visible",lambda:all(any(n.get("text")==x for n in dump("imported-home")) for x in ("QA-WIFI","QA-LTE")),20)
def consent():
    deadline=time.monotonic()+20
    while time.monotonic()<deadline:
        if state().get("desired_connection")=="true" or tun():return
        for n in dump("vpn-consent"):
            rid=n.get("resource-id","");p=n.get("package","")
            if rid=="android:id/button1" and p=="com.android.vpndialogs":
                click(n);time.sleep(.5);break
            if rid.endswith(":id/permission_allow_button") and "permissioncontroller" in p:
                click(n);time.sleep(.5);break
        time.sleep(.5)
    # AUTO may first be running the headless strict proxy probe, with no TUN yet.
def record_ready(label,start,required_name=None):
    wait("Native TUN "+label,lambda:tun() and state().get("state") in ("tun_ready","connected"),30)
    ready_ms=round((time.monotonic()-start)*1000)
    if required_name:assert state().get("active_profile_name")==required_name,state()
    (out/(label+"-ready.txt")).write_text(str(state())+"\n"+shell("ip","link","show"))
    # Independent public reachability proof needs actual Android DNS/TLS/HTTP.
    deadline=time.monotonic()+40;proved_ms=None
    while time.monotonic()<deadline:
        st=state()
        if st.get("state")=="connected":
            proved_ms=round((time.monotonic()-start)*1000);break
        if st.get("state")=="tun_ready" and "проверяю HTTPS" not in st.get("message",""):break
        time.sleep(.35)
    summary[label]={"ready_ms":ready_ms,"verified_https_ms":proved_ms,"state":state()}
    (out/(label+"-diagnostics.txt")).write_text(diagnostics())
    screen(label+"-state")
    print("MANUAL_TUN_READY",label,summary[label],flush=True)
def manual(label,name=None):
    start=time.monotonic()
    tap("Подключить VPN",label+"-tap")
    consent();record_ready(label,start,name)
def stop(label):
    tap("Отключить VPN",label+"-tap")
    wait("Explicit OFF "+label,lambda:not tun() and state().get("state")=="disconnected" and state().get("desired_connection")=="false",25)
    summary[label]={"state":state()}
def auto(label,expected,name):
    # Use the actual main AUTO surface, not a fixture calling core APIs.
    start=time.monotonic();host_started_ns=time.time_ns()
    tap("АВТО · WI-FI / LTE",label+"-tap")
    before=diagnostics()
    deadline=time.monotonic()+80;connected=False
    while time.monotonic()<deadline:
        d=diagnostics();s=state()
        if s.get("state")=="connected" and tun():
            connected=True;break
        latest=d.rsplit("AUTO: Запуск AUTO",1)[-1]
        if re.search(r"AUTO: Завершение success=false",latest) and d!=before:break
        time.sleep(.5)
    # Wait for the persisted journal after actual verified TUN; do not let an
    # unavailable log parser erase observed selection and actual physical API evidence.
    d=diagnostics();match=[]
    for _ in range(10):
        d=diagnostics();match=re.findall(r"AUTO: network=(\w+) pool=.*eligible=\d+",d)
        if match and match[-1]==expected:break
        time.sleep(.5)
    (out/(label+"-diagnostics.txt")).write_text(d)
    classification=match[-1] if match else None
    if connected:assert state().get("active_profile_name")==name,state()
    summary[label]={"connected":connected,"classification":classification,"expected":expected,
        "duration_ms":round((time.monotonic()-start)*1000),"host_started_ns":host_started_ns,"host_finished_ns":time.time_ns(),"state":state()}
    screen(label+"-result")
    print("AUTO_RESULT",label,summary[label],flush=True)
    if not connected:
        # Keep a failed strict AUTO result honest. Explicitly cancel any pending
        # operation rather than leave an emulator headless candidate running.
        try:
            if "connecting"==state().get("state") or "AUTO: Завершение success=false" not in d:
                nodes=dump(label+"-cancel")
                cancel=next((n for n in nodes if n.get("content-desc") in ("Отменить подключение","Отключить VPN","Отменить AUTO") or n.get("text")=="Отмена"),None)
                if cancel is not None:click(cancel)
        except (subprocess.SubprocessError,ET.ParseError):pass
    return connected
try:
    mode("wifi","wifi-only")
    probe("wifi-off",39100)
    import_profiles()
    manual("wifi-manual","QA-WIFI")
    probe("wifi-vpn",39101)
    handover("switch-cell",39102,"cell")
    post_switch_probe("cell-vpn",39103,[39109,39110,39111],"switch-cell-mode")
    stop("off-before-cell-auto")
    probe("cell-off",39104)
    if auto("cell-auto","CELLULAR","QA-LTE"):
        probe("cell-auto-vpn",39105)
        handover("switch-wifi",39106,"wifi")
        post_switch_probe("wifi-after",39107,[39112,39113,39114],"switch-wifi-mode")
        stop("off-after-switch")
    else:
        if tun():stop("off-after-auto-error")
        mode("wifi","wifi-return")
    if auto("wifi-auto","WIFI","QA-WIFI"):
        probe("wifi-auto-vpn",39108)
        stop("final-off")
    elif tun():stop("off-after-wifi-auto-error")
finally:
    (out/"mobile-summary.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2))
    (out/"last-diagnostics.txt").write_text(diagnostics())
    try:screen("final")
    except Exception:pass
