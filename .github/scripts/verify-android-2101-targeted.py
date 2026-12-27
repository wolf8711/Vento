"""Actual UI follow-up on the original optimized APK; no source rebuild."""
import os, re, subprocess, sys, time, xml.etree.ElementTree as ET
from pathlib import Path
out=Path(sys.argv[1]); mode=sys.argv[2]
out.mkdir(parents=True,exist_ok=True)
idx=0

def adb(*args, timeout=20):
    return subprocess.check_output(["adb",*args],timeout=timeout)

def hierarchy():
    global idx
    for _ in range(5):
        try:
            adb("shell","uiautomator","dump","/data/local/tmp/vento-targeted.xml",timeout=15)
            raw=adb("exec-out","cat","/data/local/tmp/vento-targeted.xml")
            root=ET.fromstring(raw)
            idx+=1
            (out/f"{mode}-hierarchy-{idx:03}.xml").write_bytes(raw)
            return root
        except (subprocess.SubprocessError,ET.ParseError):
            time.sleep(.5)
    raise RuntimeError("actual Android hierarchy unavailable")

def nodes(root, *, text=None, desc=None):
    return [n for n in root.iter("node") if n.get("visible-to-user")!="false"
            and n.get("package")=="com.vento.vpn"
            and (text is None or n.get("text")==text)
            and (desc is None or n.get("content-desc")==desc)]

def screenshot(name):
    (out/f"{name}.png").write_bytes(adb("exec-out","screencap","-p"))

def tap(node):
    x1,y1,x2,y2=map(int,re.findall(r"-?\d+",node.get("bounds","")))
    assert x2>x1 and y2>y1, f"not visible: {node.attrib}"
    adb("shell","input","tap",str((x1+x2)//2),str((y1+y2)//2))
    time.sleep(.6)

def swipe(down):
    size=adb("shell","wm","size").decode()
    w,h=map(int,re.findall(r"(\d+)x(\d+)",size)[-1])
    y1,y2=(h*82//100,h*50//100) if down else (h*44//100,h*79//100)
    adb("shell","input","swipe",str(w*2//3),str(y1),str(w*2//3),str(y2),"440")
    time.sleep(.5)

def find(wait=7,**kwargs):
    limit=time.monotonic()+wait
    while time.monotonic()<limit:
        root=hierarchy()
        n=nodes(root,**kwargs)
        if n: return root,n
        time.sleep(.3)
    raise AssertionError(f"missing actual visible control {kwargs}")

def open_home():
    adb("shell","am","start","-n","com.vento.vpn/.MainActivity","-f","0x10008000")
    time.sleep(.8)
    for _ in range(8):
        root=hierarchy()
        if nodes(root,desc="Настройки") and nodes(root,desc="Добавить"): return root
        if nodes(root,desc="Назад") or nodes(root,text="Настройки"):
            adb("shell","input","keyevent","4")
        time.sleep(.6)
    raise AssertionError("Home not visible after launch")

def verify_navigation():
    root=open_home()
    tap(nodes(root,desc="Настройки")[0])
    find(text="Настройки")
    # Verify actual IP control reachable, and then the visible fixed header
    # and Back action. A title in the top 10% is not a missing title.
    for step in range(24):
        root=hierarchy()
        if nodes(root,text="Предпочтительный IP"): break
        swipe(step<16)
    else: raise AssertionError("Preferred IP control absent")
    screenshot("settings-ip")
    for step in range(12):
        root=hierarchy()
        title=nodes(root,text="Настройки"); back=nodes(root,desc="Назад")
        if title and back:
            screenshot("settings-header")
            tap(back[0])
            find(desc="Настройки");find(desc="Добавить");find(desc="Подключить VPN")
            find(text="Android: блокировка без VPN не подтверждена · защита при запуске и разрыве не гарантирована")
            screenshot("returned-home")
            print("PASS actual Settings header and Back action; returned to Home.")
            return
        swipe(False)
    raise AssertionError("Settings header/Back never exposed")

def verify_current_settings_back():
    root=hierarchy()
    settings_labels=("Готовая тема","Защита при смене сервера","Совместная прокрутка","Скорость на главной","Предпочтительный IP","Настройки")
    assert any(nodes(root,text=s) for s in settings_labels),"Original test did not leave actual Vento Settings active"
    screenshot("settings-original-failure")
    for step in range(24):
        root=hierarchy()
        title=nodes(root,text="Настройки"); back=nodes(root,desc="Назад")
        if title and back:
            b=list(map(int,re.findall(r"-?\d+",back[0].get("bounds",""))))
            if b[3]-b[1]>40:
                screenshot("settings-header")
                tap(back[0])
                find(desc="Настройки");find(desc="Добавить");find(desc="Подключить VPN")
                find(text="Android: блокировка без VPN не подтверждена · защита при запуске и разрыве не гарантирована")
                screenshot("returned-home")
                print("PASS original Settings instance actual Back action clicked; Home add, settings, power and honest system-lockdown status visible.")
                return
        swipe(False)
    raise AssertionError("Original Settings Back not exposed by upward scroll")

try:
    (verify_navigation if mode=="navigation" else verify_current_settings_back)()
except Exception:
    screenshot(f"{mode}-failed")
    raise
