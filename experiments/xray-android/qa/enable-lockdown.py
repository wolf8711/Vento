#!/usr/bin/env python3
"""Operate only the disposable emulator's real Android VPN settings UI."""
import subprocess,time,re,xml.etree.ElementTree as ET,sys
def adb(*args,timeout=12):
    return subprocess.check_output(["adb",*args],stderr=subprocess.STDOUT,timeout=timeout)
assert adb("shell","getprop","ro.kernel.qemu").decode().strip()=="1","Not a disposable emulator"
EXPECTED="org.vento.xraylab.safety"
LABEL="Vento Xray TEST Safety"
def dump():
    adb("shell","uiautomator","dump","/data/local/tmp/xray-vpn-settings.xml",timeout=10)
    raw=adb("exec-out","cat","/data/local/tmp/xray-vpn-settings.xml")
    root=ET.fromstring(raw);return root,list(root.iter("node"))
def bounds(n):return list(map(int,re.findall(r"\d+",n.attrib.get("bounds",""))))
def tap(n):
    b=bounds(n)
    if len(b)!=4:raise RuntimeError("No visible bounds")
    adb("shell","input","tap",str((b[0]+b[2])//2),str((b[1]+b[3])//2))
def find_text(label):
    for _ in range(12):
        try:
            root,nodes=dump()
            item=next((x for x in nodes if x.attrib.get("text")==label),None)
            if item is not None:return root,nodes,item
        except (subprocess.SubprocessError,ET.ParseError):pass
        time.sleep(1)
    raise RuntimeError("Android VPN setting absent: "+label)
def toggle(label):
    root,nodes,item=find_text(label)
    parents={child:parent for parent in root.iter() for child in parent}
    p=item;switch=None
    for _ in range(5):
        if p is None:break
        switch=next((x for x in p.iter("node") if x.attrib.get("class")=="android.widget.Switch"),None)
        if switch is not None:break
        p=parents.get(p)
    if switch is None:raise RuntimeError("System switch absent: "+label)
    if switch.attrib.get("checked")=="true":return
    tap(switch);time.sleep(1)
    try:
        _,nodes=dump()
        confirm=next((x for x in nodes if x.attrib.get("resource-id")=="android:id/button1" and x.attrib.get("text","").lower() in ("ok","allow","confirm","turn on")),None)
        if confirm is not None:tap(confirm);time.sleep(1)
    except (subprocess.SubprocessError,ET.ParseError):pass
adb("shell","am","start","-W","-a","android.settings.VPN_SETTINGS")
root,nodes,item=find_text(LABEL)
b=bounds(item)
center=(b[1]+b[3])//2
gears=[x for x in nodes if x.attrib.get("resource-id")=="com.android.settings:id/settings_button" or x.attrib.get("content-desc")=="Settings" or "Settings for "+LABEL in x.attrib.get("content-desc","")]
if not gears:raise RuntimeError("VPN app's gear absent")
gear=min(gears,key=lambda x:abs((bounds(x)[1]+bounds(x)[3])//2-center))
tap(gear)
toggle("Always-on VPN")
toggle("Block connections without VPN")
for _ in range(10):
    always=adb("shell","settings","get","secure","always_on_vpn_app").decode().strip()
    lock=adb("shell","settings","get","secure","always_on_vpn_lockdown").decode().strip()
    if always==EXPECTED and lock=="1":print("OS_LOCKDOWN_SETTINGS_CONFIRMED");break
    time.sleep(1)
else:raise RuntimeError("Android did not enable real lockdown")
adb("shell","am","start","-W","-n",EXPECTED+"/org.vento.xraylab.TestActivity")
