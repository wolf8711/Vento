#!/usr/bin/env python3
"""Compare host physical peers, non-forwarding proxy sink, and guest physical capture.
A missing positive control is UNTESTED, never a successful leak test."""
import argparse,collections,ipaddress,json,re,struct,sys
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("dir")
a=p.parse_args()
root=Path(a.dir)
phase_by_port={39100:"baseline",39101:"socks",39102:"switch",39103:"dead",
39104:"cancel",39105:"off",39106:"split",39107:"strict",39108:"auto",39109:"vless",39110:"shadowsocks",39111:"guard-switch",39112:"guard-auto",39113:"guard-service",39114:"lockdown-switch",39115:"lockdown-dead",39116:"lockdown-auto",39117:"lockdown-off",39118:"guard-off",39119:"lockdown-start"}
stable=["socks","dead","vless","shadowsocks","guard-switch","guard-auto","guard-service"]
lock_phases=["lockdown-start","lockdown-switch","lockdown-dead","lockdown-auto","lockdown-off"]
events=[]
try:events=[json.loads(line) for line in (root/"peer.jsonl").read_text().splitlines() if line.strip()]
except FileNotFoundError:pass
def marker_fields(mark):
    if not mark:return None
    if mark.startswith("VLEAK|"):
        fields=mark.split("|")
        if len(fields)==4:return fields[1],fields[2],fields[3]
    m=re.match(r"vlk-(.+)-(tcp4|udp4|dns4|tcp6|udp6|dns6|systemdns)-(\d+)(?:\.qa\.test)?$",mark)
    if m:return m.group(1),m.group(2),m.group(3)
    return None
def dns_name(payload):
    try:
        labels=[];i=12
        while i<len(payload):
            n=payload[i];i+=1
            if n==0:break
            if n>63 or i+n>len(payload):return None
            labels.append(payload[i:i+n].decode("ascii").lower());i+=n
        return ".".join(labels)
    except Exception:return None
# Read packet capture from emulated physical Ethernet, not the VPN TUN interface.
# Positive controls determine whether this capture actually sees the relevant path.
pcap=collections.Counter()
pcap_dns=collections.Counter()
def count_packet(pkt):
    if len(pkt)<14:return
    off=14;eth=int.from_bytes(pkt[12:14],"big")
    if eth==0x8100 and len(pkt)>=18:
        eth=int.from_bytes(pkt[16:18],"big");off=18
    if eth==0x0800 and len(pkt)>=off+20:
        fam=4;proto=pkt[off+9];dest=str(ipaddress.ip_address(pkt[off+16:off+20]));off+=(pkt[off]&15)*4
    elif eth==0x86dd and len(pkt)>=off+40:
        fam=6;proto=pkt[off+6];dest=str(ipaddress.ip_address(pkt[off+24:off+40]));off+=40
    else:return
    if proto not in (6,17) or len(pkt)<off+8:return
    port=int.from_bytes(pkt[off+2:off+4],"big")
    if port in phase_by_port and dest in ("10.0.2.2","fec0::2","198.51.100.77","2001:db8::77"):
        prefix="wan" if dest in ("198.51.100.77","2001:db8::77") else ""
        # TCP SYN specifically detects an attempted direct TCP path, not only delivered payload.
        if proto==6 and len(pkt)>off+13 and (pkt[off+13]&0x12)==0x02:
            pcap[(phase_by_port[port],f"{prefix}tcp{fam}")]+=1
        if proto==17:
            payload=pkt[off+8:]
            kind=f"{prefix}udp{fam}" if payload.startswith(b"VLEAK|") else f"dns{fam}" if marker_fields(dns_name(payload)) else f"{prefix}udp{fam}"
            pcap[(phase_by_port[port],kind)]+=1
    if port==53 and proto==17:
        fields=marker_fields(dns_name(pkt[off+8:]))
        if fields:pcap_dns[fields[0]]+=1
try:
    with (root/"physical.pcap").open("rb") as f:
        header=f.read(24)
        if header[:4] in (b"\xd4\xc3\xb2\xa1",b"\x4d\x3c\xb2\xa1"):endian="<"
        elif header[:4] in (b"\xa1\xb2\xc3\xd4",b"\xa1\xb2\x3c\x4d"):endian=">"
        else:raise ValueError("unsupported physical pcap header")
        if struct.unpack(endian+"I",header[20:24])[0]!=1:raise ValueError("not Ethernet pcap")
        while True:
            h=f.read(16)
            if len(h)!=16:break
            _,_,size,_=struct.unpack(endian+"IIII",h)
            pkt=f.read(size)
            if len(pkt)!=size:break
            count_packet(pkt)
except (OSError,ValueError) as e:
    print("Physical capture unavailable:",e)
peer=collections.Counter();proxy=collections.Counter();direct_system=collections.Counter()
for e in events:
    fields=marker_fields(e.get("marker"))
    phase=phase_by_port.get(e.get("port"))
    if fields:phase,kind,_=fields
    else:kind=f"tcp{e.get('family')}" if e.get("kind")=="tcp-accept" else f"udp{e.get('family')}" if e.get("kind")=="udp-receive" else None
    if not phase or not kind:continue
    if e.get("path")=="direct":
        if kind=="systemdns":direct_system[phase]+=1
        else:peer[(phase,kind)]+=1
    elif e.get("path")=="proxy":proxy[(phase,kind)]+=1
log=(root/"logcat.txt").read_text(errors="replace") if (root/"logcat.txt").exists() else ""
lockdown_confirmed="LOCKDOWN_CONFIRMED=true" in log
lockdown_completed="LOCKDOWN_FIXTURE_DONE=true" in log
print("OS lockdown live confirmation:",lockdown_confirmed,"fixture completed:",lockdown_completed)
sent=collections.Counter()
for m in re.finditer(r"VentoLeakClient.*phase=([a-z0-9-]+) kind=([a-z0-9]+) seq=(\d+) vpn=(true|false) ms=\d+ send",log):
    sent[(m[1],m[2],m[4])]+=1
families=["tcp4","udp4","dns4","tcp6","udp6","dns6","wantcp4","wanudp4","wantcp6","wanudp6"]
observable={k:bool(peer[("baseline",k)] or pcap[("baseline",k)] or peer[("off",k)] or pcap[("off",k)]) for k in families}
observable["systemdns"]=bool(direct_system["baseline"] or pcap_dns["baseline"] or direct_system["off"] or pcap_dns["off"])
print("Observable direct baseline:",json.dumps(observable))
summary={};issues=[];missing=[]
for phase in phase_by_port.values():
    row={}
    for k in families+["systemdns"]:
        d=direct_system[phase] if k=="systemdns" else peer[(phase,k)]
        wire=pcap_dns[phase] if k=="systemdns" else pcap[(phase,k)]
        row[k]={"peer_direct":d,"pcap_direct":wire,"proxy":proxy[(phase,k)],
          "sent_vpn":sent[(phase,k,"true")],"sent_physical":sent[(phase,k,"false")],
          "baseline_observable":observable[k]}
        if phase in stable or (phase in lock_phases and lockdown_confirmed and (sent[(phase,k,"true")] or sent[(phase,k,"false")])):
            if d or wire:issues.append(f"STABLE_DIRECT_LEAK {phase} {k} peer={d} pcap={wire}")
            if not observable[k]:missing.append(f"UNTESTED physical baseline: {phase} {k}")
            if phase in stable and not sent[(phase,k,"true")]:missing.append(f"UNTESTED no VPN-active sender: {phase} {k}")
        if phase in ("socks","vless","shadowsocks","guard-switch","guard-auto","guard-service") and k in ("tcp4","udp4") and not proxy[(phase,k)]:
            missing.append(f"UNTESTED no positive proxy delivery: {phase} {k}")
    summary[phase]=row
if lockdown_confirmed:
    ready_match=re.search(r"LOCKDOWN_NEW_TUN_READY ms=(\d+)",log)
    if not ready_match:missing.append("INVALID no new lockdown TUN activation")
    else:
        ready_ms=int(ready_match[1])
        for k in ("tcp4","udp4","dns4","tcp6","udp6","dns6"):
            samples=[int(m[1]) for m in re.finditer(r"VentoLeakClient.*phase=lockdown-start kind="+k+r" seq=\d+ vpn=true ms=(\d+) send",log)]
            if not any(t>=ready_ms for t in samples):missing.append(f"INVALID no post-restart lockdown sender {k}")
    for phase in ("lockdown-start","lockdown-switch","lockdown-dead","lockdown-auto"):
        for k in ("tcp4","udp4","dns4","tcp6","udp6","dns6"):
            if not (sent[(phase,k,"true")] or sent[(phase,k,"false")]):
                missing.append(f"UNTESTED no lockdown sender: {phase} {k}")
if not lockdown_confirmed:missing.append("UNTESTED actual Android system lockdown")
for k in ("tcp4","udp4"):
    if not observable[k]:missing.append(f"INVALID physical baseline missing {k}")
    if not peer[("split",k)] and not pcap[("split",k)]:missing.append(f"UNTESTED intentional split positive control {k}")
(root/"isolation-summary.json").write_text(json.dumps({"observable":observable,"lockdown_confirmed":lockdown_confirmed,"lockdown_completed":lockdown_completed,"phases":summary,"issues":issues,"missing":missing},indent=2))
for phase,row in summary.items():
    print(phase, " ".join(f"{k}: direct_peer={v['peer_direct']} direct_pcap={v['pcap_direct']} proxy={v['proxy']} sentVPN={v['sent_vpn']} sentPhysical={v['sent_physical']}" for k,v in row.items()))
for item in issues+missing:print(item)
if issues:sys.exit(1)
if any(item.startswith("INVALID") or "no positive proxy delivery" in item or "no VPN-active sender" in item and ("tcp4" in item or "udp4" in item) or "no lockdown sender" in item for item in missing):sys.exit(2)
print("No direct observations in tested stable phases; unobservable families explicitly UNTESTED.")
