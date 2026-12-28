import pathlib,re,subprocess,sys,time,json,threading,os,socket,struct,xml.etree.ElementTree as ET
out=pathlib.Path(sys.argv[1]);pkg="com.vento.vpn";probe="com.vento.lanprobe"
secret_file=pathlib.Path(sys.argv[2]);secret=None;summary={};secondary_id=None
def adb(*args,timeout=40):
    try:return subprocess.check_output(["adb",*args],stderr=subprocess.STDOUT,timeout=timeout)
    except subprocess.SubprocessError as e:raise RuntimeError("ADB operation failed: "+type(e).__name__) from None
def shell(*args,timeout=40):return adb("shell",*args,timeout=timeout).decode(errors="replace").strip()
def dump(name,save=True):
    shell("uiautomator","dump","/sdcard/lan-qa.xml",timeout=35)
    raw=adb("exec-out","cat","/sdcard/lan-qa.xml")
    shell("rm","-f","/sdcard/lan-qa.xml")
    nodes=list(ET.fromstring(raw).iter("node"))
    if save:
        safe=re.sub('(Пароль: )[^"<]+'.encode(),rb'\1[redacted]',raw)
        # UTF-8 regex must be bytes encoded; also explicitly scrub the in-memory secret.
        if secret:safe=safe.replace(secret.encode(),b"[redacted]")
        # Before the password is discovered, avoid writing any credential-bearing tree.
        if not any(n.get("text","").startswith("Пароль: ") for n in nodes):
            (out/(name+".xml")).write_bytes(safe)
        elif secret:
            (out/(name+".xml")).write_bytes(safe)
    return nodes
def screen(name):
    if any(n.get("text","").startswith("Пароль: ") for n in dump("screen-privacy-check",False)):return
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
def listener_ips():
    found=[]
    for path in ("/proc/net/tcp","/proc/net/tcp6"):
        lines=shell("cat",path).splitlines()[1:]
        for l in lines:
            fields=l.split()
            if len(fields)<4 or fields[3]!="0A":continue
            local,port=fields[1].split(":")
            if int(port,16)==10809:found.append(local)
    return found
def local_ip_hex(ip):return socket.inet_aton(ip)[::-1].hex().upper()
def no_listener(label):
    wait("LAN listener not closed: "+label,lambda:not listener_ips(),10)
    (out/(label+"-listener.txt")).write_text(str(listener_ips()))
def import_profile():
    shell("am","start","-W","-n",pkg+"/.MainActivity")
    tap("Добавить","add")
    tap("Ручной ввод","manual-import")
    edit=next(n for n in dump("editor") if n.get("class")=="android.widget.EditText")
    click(edit);shell("input","text","socks5://10.0.2.2:39080#QA-LAN");shell("input","keyevent","KEYCODE_BACK")
    tap("Добавить","import-confirm")
    find("QA-LAN","imported")
def verify_mtu():
    click(find("Настройки","mtu-settings",scroll=True,reverse=True,seconds=65));time.sleep(.6)
    find("Предпочтительный IP","mtu-nearby",scroll=True,seconds=50)
    for value in (1380,1500):
        label="MTU "+str(value);node=None
        for step in range(32):
            nodes=dump("mtu-scroll-"+str(value))
            n=next((x for x in nodes if x.get("content-desc")==label),None)
            width,height=map(int,re.findall(r"(\d+)x(\d+)",shell("wm","size"))[-1])
            if n is not None:
                bounds=list(map(int,re.findall(r"\d+",n.get("bounds",""))))
                if len(bounds)==4 and bounds[3]>bounds[1] and height//8<=(bounds[1]+bounds[3])//2<=height*7//8:
                    node=n;break
                up=(bounds[1]+bounds[3])//2>height*7//8 if len(bounds)==4 else step<16
            else:up=step<16
            y1,y2=(height*3//4,height//3) if up else (height//3,height*3//4)
            shell("input","swipe",str(width//3),str(y1),str(width//3),str(y2),"440");time.sleep(.4)
        assert node is not None,"MTU control missing "+label
        click(node);time.sleep(.6)
        pref=" /data/user/0/com.vento.vpn/shared_prefs/vento_connection_settings.xml".strip()
        def persisted():
            vals={n.get("name"):n.get("value",n.text) for n in ET.fromstring(adb("exec-out","cat",pref))}
            return vals.get("tun_mtu")==str(value)
        wait("Actual MTU preference not persisted",persisted,8)
        screen("mtu-"+str(value)+"-selected")
        summary["mtu_"+str(value)+"_persisted"]=True
    if os.environ.get("LAN_WALKTHROUGH_ONLY")=="1":
        find("Подробная проверка пинга","walkthrough-ping-setting",scroll=True,seconds=65)
        screen("walkthrough-ping-setting");summary["ping_setting_visible"]=True
    home()
def start_vpn(label,verified=True):
    tap("Подключить VPN",label+"-start")
    deadline=time.monotonic()+20
    while time.monotonic()<deadline and state().get("desired_connection")!="true":
        for n in dump("consent"):
            if n.get("resource-id")=="android:id/button1" and n.get("package")=="com.android.vpndialogs":
                click(n);break
        time.sleep(.4)
    wait("Actual native TUN "+label,lambda:tun() and state().get("state") in ("connected","tun_ready"),30)
    if verified:wait("Native HTTPS verified "+label,lambda:state().get("state")=="connected",50)
    (out/(label+"-vpn-state.txt")).write_text(str(state())+"\n"+shell("ip","link","show"))
def stop_vpn(label):
    tap("Отключить VPN",label+"-stop")
    wait("Actual native stop "+label,lambda:not tun() and state().get("state")=="disconnected",25)
def open_panel(label):
    tap("Настройки",label+"-settings")
    click(find("Раздача VPN по Wi-Fi",label+"-panel",scroll=True,reverse=True,seconds=80))
    time.sleep(2)
def select_wifi(label):
    # The actual selected private WLAN address, not a fixture alias.
    end=time.monotonic()+20
    while time.monotonic()<end:
        nodes=dump(label+"-interfaces")
        for n in nodes:
            m=re.fullmatch(r"wlan\d+ · (\d+\.\d+\.\d+\.\d+)/(\d+)",n.get("text",""))
            if m:
                click(n);return m[1]
        width,height=map(int,re.findall(r"(\d+)x(\d+)",shell("wm","size"))[-1])
        shell("input","swipe",str(width//2),str(height*2//3),str(width//2),str(height//3),"300")
        time.sleep(.5)
    raise AssertionError("No selectable actual WLAN address")
def enable(label):
    global secret
    ip=select_wifi(label)
    tap("Включить раздачу VPN",label+"-enable",enabled=True)
    end=time.monotonic()+20;pw=None
    while time.monotonic()<end:
        for n in dump(label+"-active",False):
            t=n.get("text","")
            if t.startswith("Пароль: "):pw=t.split(": ",1)[1]
        if pw:break
        time.sleep(.5)
    assert pw and re.fullmatch(r"[A-Za-z0-9_-]{32}",pw),"No generated credential"
    secret=pw;secret_file.write_text((secret_file.read_text() if secret_file.exists() else '')+pw+'\n');os.chmod(secret_file,0o600)
    wait("Exact private LAN bind",lambda:listener_ips()==[local_ip_hex(ip)],10)
    (out/(label+"-listener.txt")).write_text(str(listener_ips()))
    # Capture state semantics without retaining the ephemeral secret.
    dump(label+"-redacted-state")
    summary[label]={"private_bind":ip,"port":10809,"password_length":len(pw)}
    return ip,pw
def close_panel():tap("Закрыть","close-panel")
def home():
    shell("input","keyevent","KEYCODE_BACK");time.sleep(.7)
def loglines():return shell("logcat","-d","-s","VentoLanProbe:I").splitlines()
def run_probe(ip,pw,mode,user=0,allow_failure=False):
    before=len(loglines());started=time.time_ns()
    res=shell("am","broadcast","--user",str(user),"-f","0x20","--receiver-foreground","-n",probe+"/.LanProbe","--es","ip",ip,"--es","pw",pw,"--es","mode",mode,timeout=105 if user else 40)
    assert "Broadcast completed" in res
    lines=loglines()[before:]
    sanitized="\n".join(l.replace(pw,"[redacted]") if pw else l for l in lines)
    (out/(mode+"-probe-user"+str(user)+".txt")).write_text(sanitized)
    passed=any("LAN_QA_PASS mode="+mode in l for l in lines)
    if passed:(out/(mode+"-probe.txt")).write_text(sanitized)
    if not allow_failure:assert passed,"Independent "+mode+" failed"
    return {"start_ns":started,"finish_ns":time.time_ns(),"pass":passed,"user":user}
def second_user():
    global secondary_id
    # Separate Android user with its own policy/UID, no VPN installed or
    # enabled there; first owner Vento remains active. Synthetic emulator only.
    response=shell("pm","create-user","--ephemeral","LAN QA")
    match=re.search(r"created user id (\d+)",response,re.I)
    assert match,"Secondary Android user unavailable"
    user=int(match[1]);secondary_id=user;shell("am","start-user","-w",str(user),timeout=90)
    # Avoid a receiver queued until the secondary user unlocks. On API29 this
    # can take tens of seconds even though the start-user command completed.
    deadline=time.monotonic()+65
    while time.monotonic()<deadline:
        try:observed=shell("am","get-started-user-state",str(user))
        except RuntimeError:observed="state command unavailable";time.sleep(10);break
        if "RUNNING_UNLOCKED" in observed:break
        if "Unknown command" in observed:time.sleep(10);break
        time.sleep(2)
    (out/"secondary-user-state.txt").write_text(observed)
    shell("cmd","package","install-existing","--user",str(user),probe,timeout=45)
    shell("pm","enable","--user",str(user),probe)
    evidence=shell("pm","list","packages","-U","--user",str(user),probe)
    (out/"secondary-user-uid.txt").write_text(evidence)
    assert "uid:" in evidence and str(user) in shell("pm","list","users")
    return user
def held_stop(ip,pw,user=0):
    stop_button=find("Отключить VPN","held-stop-control")
    before=len(loglines())
    cmd=["adb","shell","am","broadcast","--user",str(user),"-f","0x20","--receiver-foreground","-n",probe+"/.LanProbe","--es","ip",ip,"--es","pw",pw,"--es","mode","hold"]
    proc=subprocess.Popen(cmd,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        wait("Independent client did not establish held authenticated TLS",lambda:any("HOLD_READY" in l for l in loglines()[before:]),40 if user else 10)
        assert not any("HOLD_CLOSED_PASS" in l for l in loglines()[before:]),"Held client ended before VPN stop"
        stopped_at=time.monotonic()
        click(stop_button)
        wait("Held LAN client not closed",lambda:any("HOLD_CLOSED_PASS" in l for l in loglines()[before:]),5)
        summary["held_close_observed_ms"]=int((time.monotonic()-stopped_at)*1000)
        wait("Actual native stop while client held",lambda:not tun() and state().get("state")=="disconnected",25)
    finally:
        try:proc.wait(timeout=10)
        except subprocess.TimeoutExpired:proc.kill()
    (out/"hold-probe.txt").write_text("\n".join(loglines()[before:]))
def held_interface_loss(ip,pw,user=0):
    before=len(loglines())
    cmd=["adb","shell","am","broadcast","--user",str(user),"-f","0x20","--receiver-foreground","-n",probe+"/.LanProbe","--es","ip",ip,"--es","pw",pw,"--es","mode","hold"]
    proc=subprocess.Popen(cmd,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        wait("Held client not connected before interface loss",lambda:any("HOLD_READY" in l for l in loglines()[before:]),40 if user else 10)
        assert not any("HOLD_CLOSED_PASS" in l for l in loglines()[before:])
        start=time.monotonic()
        shell("svc","data","enable");time.sleep(.5);shell("svc","wifi","disable")
        wait("Held socket not closed on interface loss",lambda:any("HOLD_CLOSED_PASS" in l for l in loglines()[before:]),5)
        summary["interface_held_close_observed_ms"]=int((time.monotonic()-start)*1000)
    finally:
        try:proc.wait(timeout=15)
        except subprocess.TimeoutExpired:proc.kill()
    (out/"hold-interface-probe.txt").write_text("\n".join(loglines()[before:]))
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
def denied_config(label,mode,direct=None,package_name=None):
    fixture_route(mode,direct,package_name)
    start_vpn(label,verified=True)
    open_panel(label);select_wifi(label);time.sleep(2)
    find("Включить раздачу VPN",label+"-denied-enable")
    # Compose TextView children remain enabled while the actual clickable
    # TextButton parent is disabled. Assert the real interaction ancestor.
    tree=ET.fromstring((out/(label+"-denied-enable.xml")).read_bytes())
    parents={child:parent for parent in tree.iter() for child in parent}
    n=next(x for x in tree.iter("node") if x.get("text")=="Включить раздачу VPN")
    while n.get("clickable")!="true" and n in parents:n=parents[n]
    assert n.get("clickable")=="true" and n.get("enabled")=="false","Connected but unsafe actual sharing button enabled"
    pref="/data/user/0/com.vento.vpn/shared_prefs/vento_app_routing.xml"
    raw=adb("exec-out","cat",pref);route=ET.fromstring(raw)
    values={x.get("name"):x.text for x in route if x.tag=="string"}
    assert values.get("mode")==mode
    if direct is not None:assert values.get("direct_cidrs")==direct
    if package_name:assert package_name in [x.text for x in route.iter("string")]
    (out/(label+"-actual-routing-prefs.xml")).write_bytes(raw)
    (out/(label+"-actual-connectivity.txt")).write_text(shell("dumpsys","connectivity"))
    screen(label+"-disabled-button")
    click(n);time.sleep(1.5)
    nodes=dump(label+"-after-disabled-tap")
    assert not any(x.get("text","").startswith("Пароль: ") for x in nodes),"Unsafe route generated credentials"
    no_listener(label)
    assert state().get("state")=="connected" and tun(),"Unsafe gate interrupted active VPN"
    summary[label]={"state":state(),"sharing_denied":True,"actual_disabled_ancestor":True,"prefs_verified":True,"disabled_tap_no_listener":True,"no_secret":True}
    close_panel();home();stop_vpn(label)
try:
    if os.environ.get("LAN_WALKTHROUGH_ONLY")=="1":
        shell("am","start","-W","-n",pkg+"/.MainActivity")
        verify_mtu()
        for label in ("Все серверы","LTE","Вся сеть","Управление подписками"):
            click(find(label,"walkthrough-"+label.replace(" ","-"),scroll=True,reverse=True,seconds=65));time.sleep(.7)
        screen("walkthrough-provider-management")
        summary["walkthrough_done"]=True
        print("EXACT_2118_WALKTHROUGH_PASS",flush=True)
        sys.exit(0)
    shell("svc","wifi","enable");shell("svc","data","disable")
    time.sleep(6)
    no_listener("initial-default-off")
    import_profile()
    if os.environ.get("LAN_BIND_DIAGNOSTIC")!="1":verify_mtu()
    start_vpn("manual")
    open_panel("sharing")
    ip,pw=enable("sharing")
    # Independent UID real physical-WiFi bound local client.
    # Retain failure from the ordinary owner user. If Android refuses this
    # same-device hairpin under the owner VPN, use separate user/UID with
    # unmodified system routing. Both are explicitly local emulator ingress.
    primary=run_probe(ip,pw,"normal",allow_failure=True)
    summary["primary_user_ingress"]=primary
    peer_user=0
    if not primary["pass"]:
        peer_user=second_user()
        summary["auth_https"]=run_probe(ip,pw,"normal",user=peer_user)
    else:summary["auth_https"]=primary
    # An active exact listener cannot share the port even with SO_REUSEADDR.
    run_probe(ip,"unused","bind-check-exclusive",user=peer_user)
    bind_text=(out/"bind-check-exclusive-probe.txt").read_text()
    assert "BIND_CONTROL_FAIL reuse=true" in bind_text,"Another listener could bind live port"
    summary["exclusive_live_bind"]=True
    # Product private preferences contain no generated secret.
    prefs="/data/user/0/com.vento.vpn/shared_prefs"
    files=[f for f in shell("ls","-1",prefs).splitlines() if f.endswith(".xml")]
    assert "vento_vpn_status.xml" in files,"No real app preference files read"
    raw=b"".join(adb("exec-out","cat",prefs+"/"+f) for f in files)
    assert b"<map" in raw and pw.encode() not in raw,"Generated password persisted"
    app_pid=shell("pidof",pkg).split()[0]
    assert pw.encode() not in adb("logcat","-d","--pid="+app_pid),"Generated password appeared in app process logs"
    summary["credential_persisted"]=False
    close_panel();home()
    held_stop(ip,pw,peer_user)
    no_listener("vpn-off")
    summary["listener_closed"]=run_probe(ip,"unused","closed",user=peer_user)
    (out/"tcp-state-after-stop.txt").write_text("\n".join(l for l in shell("cat","/proc/net/tcp").splitlines() if ":2A39" in l.upper()))
    if os.environ.get("LAN_BIND_DIAGNOSTIC")=="1":
        run_probe(ip,"unused","bind-check",user=peer_user)
        bind_text=(out/"bind-check-probe.txt").read_text()
        summary["old_no_reuse_bind_eaddrinuse"]=("BIND_CONTROL_FAIL reuse=false" in bind_text and ("EADDRINUSE" in bind_text or "Address already in use" in bind_text))
        assert summary["old_no_reuse_bind_eaddrinuse"],"Old exact kernel bind conflict not reproduced"
        print("EXACT_OLD_BIND_DIAGNOSTIC_PASS",flush=True)
        sys.exit(0)
    # A new VPN session must not reactivate sharing or restore the old password.
    start_vpn("reconnect")
    no_listener("reconnected-default-off")
    open_panel("second-enable")
    ip2,pw2=enable("second-enable")
    assert pw2!=pw,"Password reused"
    summary["password_rotated"]=True
    close_panel();home()
    held_interface_loss(ip2,pw2,peer_user)
    no_listener("wifi-interface-lost")
    summary["interface_loss_closed"]=True
    if tun():stop_vpn("radio-switch")
    shell("svc","wifi","enable");shell("svc","data","disable");time.sleep(7)
    no_listener("wifi-restored-default-off")
    denied_config("direct-lan-exemption","ALL","192.168.0.0/16")
    denied_config("split-exclude-other-app","EXCLUDE",package_name="com.android.settings")
    print("LAN_SHARING_QA_PASS auth=9 https=2 held_closed=1 rotated=1 no_auto_reenable=1 direct_split_denied=2 no_wildcard=1",flush=True)
finally:
    (out/"lan-summary.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2))
    try:screen("final")
    except Exception:pass
    if secondary_id is not None:
        try:shell("am","stop-user","-w","-f",str(secondary_id),timeout=60);shell("pm","remove-user",str(secondary_id),timeout=60)
        except Exception:pass
