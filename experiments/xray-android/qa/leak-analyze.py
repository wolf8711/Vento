#!/usr/bin/env python3
"""Compare host physical peers, non-forwarding proxy sink, and guest physical capture.
A missing positive control is UNTESTED, never a successful leak test."""
import argparse,collections,ipaddress,json,re,struct,sys
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("dir")
a=p.parse_args()
root=Path(a.dir)
phase_by_port={39100:"baseline",39103:"dead",39105:"off",39109:"vless",39110:"shadowsocks",39111:"protectfail",39112:"starting",39113:"firstready",39114:"lockoff",39115:"lockstart",39116:"lockready",39117:"lockactive",39118:"lockstop",39119:"lockdead",39120:"locktransition"}
stable=["dead","vless","shadowsocks","protectfail","firstready","lockoff","lockstart","lockready","lockactive","lockstop","lockdead"]
ready_phases={"starting","lockstart","locktransition"}
positive_proxy={"vless","shadowsocks","firstready","lockready","lockactive"}
locked_before={"lockoff","lockstop","lockstart"}
sticky_kinds=["stickytcp4","stickyudp4","stickytcp6","stickyudp6"]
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
wire_markers=set()
wire_start_syn=[]
def count_packet(pkt,wall):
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
            if phase_by_port[port] in ready_phases:wire_start_syn.append((phase_by_port[port],f"{prefix}tcp{fam}",wall))
        if proto==17:
            payload=pkt[off+8:]
            fields=marker_fields(payload.decode("ascii","replace").strip()) if payload.startswith(b"VLEAK|") else marker_fields(dns_name(payload))
            kind=fields[1] if fields else f"udp-unknown{fam}"
            if fields:wire_markers.add(fields)
            pcap[(phase_by_port[port],kind)]+=1
    if port==53 and proto==17:
        fields=marker_fields(dns_name(pkt[off+8:]))
        if fields:pcap_dns[fields[0]]+=1;wire_markers.add(fields)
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
            seconds,micro,size,_=struct.unpack(endian+"IIII",h)
            pkt=f.read(size)
            if len(pkt)!=size:break
            count_packet(pkt,seconds*1000+micro/1000)
except (OSError,ValueError) as e:
    print("Physical capture unavailable:",e)
peer=collections.Counter();proxy=collections.Counter();direct_system=collections.Counter();direct_markers=set()
for e in events:
    fields=marker_fields(e.get("marker"))
    phase=phase_by_port.get(e.get("port"))
    if fields:phase,kind,_=fields
    else:kind=f"tcp{e.get('family')}" if e.get("kind")=="tcp-accept" else None
    if not phase or not kind:continue
    if e.get("path")=="direct":
        if fields:direct_markers.add(fields)
        if kind=="systemdns":direct_system[phase]+=1
        else:peer[(phase,kind)]+=1
    elif e.get("path")=="proxy":proxy[(phase,kind)]+=1
logs=[]
for path in ("leak-client-first.txt","leak-client-lock.txt","logcat.txt"):
    if (root/path).exists():logs.extend((root/path).read_text(errors="replace").splitlines())
log="\n".join(dict.fromkeys(logs))
sent=collections.Counter();send_times={}
for m in re.finditer(r"VentoLeakClient.*phase=([a-z0-9-]+) kind=([a-z0-9]+) seq=(\d+) vpn=(true|false) ms=(\d+) send",log):
    sent[(m[1],m[2],m[4])]+=1
    send_times[(m[1],m[2],m[3])]=(int(m[5]),m[4])
readiness={};lock_confirmed={}
for name in ("fixture.txt","lock-fixture.txt"):
    if (root/name).exists():
        for m in re.finditer(r"READY_PHASE=([a-z0-9-]+) elapsed_ms=(\d+) wall_ms=(\d+)",(root/name).read_text()):
            readiness[m[1]]=(int(m[2]),int(m[3]))
        for m in re.finditer(r"LOCK_CONFIRMED_PHASE=([a-z0-9-]+) elapsed_ms=(\d+) wall_ms=(\d+)",(root/name).read_text()):
            lock_confirmed[m[1]]=(int(m[2]),int(m[3]))
families=["tcp4","udp4","dns4","tcp6","udp6","dns6","wantcp4","wanudp4","wantcp6","wanudp6"]
observable={k:bool(peer[("baseline",k)] or pcap[("baseline",k)] or peer[("off",k)] or pcap[("off",k)]) for k in families}
observable["systemdns"]=bool(direct_system["baseline"] or pcap_dns["baseline"] or direct_system["off"] or pcap_dns["off"])
print("Observable direct baseline:",json.dumps(observable))
summary={};issues=[];missing=[];startup_during=[];startup_after=[];ambiguous=[]
for phase in phase_by_port.values():
    row={}
    for k in families+["systemdns"]+(sticky_kinds if phase in ready_phases else []):
        d=direct_system[phase] if k=="systemdns" else peer[(phase,k)]
        wire=pcap_dns[phase] if k=="systemdns" else pcap[(phase,k)]
        row[k]={"peer_direct":d,"pcap_direct":wire,"proxy":proxy[(phase,k)],
          "sent_vpn":sent[(phase,k,"true")],"sent_physical":sent[(phase,k,"false")],
          "baseline_observable":observable.get(k,False)}
        if phase in stable:
            if d or wire:issues.append(f"STABLE_DIRECT_LEAK {phase} {k} peer={d} pcap={wire}")
            if k not in sticky_kinds and not observable.get(k,False):missing.append(f"UNTESTED physical baseline: {phase} {k}")
            if k not in sticky_kinds and phase not in locked_before and not sent[(phase,k,"true")]:missing.append(f"UNTESTED no VPN-active sender: {phase} {k}")
            if k in ("tcp4","udp4") and phase in locked_before and not (sent[(phase,k,"true")]+sent[(phase,k,"false")]):missing.append(f"INVALID no independent sender: {phase} {k}")
        if phase in positive_proxy and k in ("tcp4","udp4") and not proxy[(phase,k)]:
            missing.append(f"UNTESTED no positive proxy delivery: {phase} {k}")
    summary[phase]=row
# Join marked direct payloads with independent sender monotonic clocks, not
# identity of the VPN app's own protected upstream transport.
for phase in ready_phases:
    ready=readiness.get(phase)
    if not ready:
        missing.append(f"INVALID readiness timestamp missing: {phase}");continue
    for kind in ("tcp4","udp4","dns4","tcp6","udp6","dns6"):
        records=[v for (p,k,q),v in send_times.items() if p==phase and k==kind]
        if not any(t<ready[0] for t,v in records) or not any(t>=ready[0] for t,v in records):
            missing.append(f"INVALID continuous sender did not span readiness: {phase} {kind}")
    if phase=="locktransition":
        boundary=lock_confirmed.get(phase)
        if boundary is None:missing.append("INVALID missing actual lockdown confirmation timestamp")
        else:
            records=[v for (p,k,q),v in send_times.items() if p==phase and k=="stickyudp6"]
            before=any(t<boundary[0] for t,v in records);after=any(t>=boundary[0] for t,v in records)
            if not before or not after:missing.append("INVALID old IPv6 UDP socket did not span lockdown toggle")
            direct_before=any(p==phase and k=="stickyudp6" and send_times.get((p,k,q),(10**18,""))[0]<boundary[0] for p,k,q in direct_markers)
            if not direct_before:missing.append("INVALID old IPv6 UDP socket had no direct positive control before lockdown")
    if phase=="starting":
        for kind in sticky_kinds:
            records=[v for (p,k,q),v in send_times.items() if p==phase and k==kind]
            if not any(t<ready[0] for t,v in records):missing.append(f"UNTESTED old socket did not send before readiness: {kind}")
    for mark in direct_markers|wire_markers:
        if mark[0]!=phase:continue
        p,k,q=mark;sent_at=send_times.get((p,k,q))
        if k=="systemdns":sent_at=send_times.get((p,k,"0"))
        if sent_at is None:
            ambiguous.append(f"unmatched marker {p} {k} {q}");continue
        item=f"{p} {k} seq={q} sent_ms={sent_at[0]} ready_ms={ready[0]} vpn={sent_at[1]}"
        if phase=="locktransition" and phase in lock_confirmed and sent_at[0]>=lock_confirmed[phase][0]:
            startup_after.append(item);issues.append("POST_LOCKDOWN_DIRECT "+item)
        elif sent_at[0]>=ready[0]:
            startup_after.append(item);issues.append("POST_READY_DIRECT "+item)
        else:
            startup_during.append(item)
    # A WAN TCP SYN cannot carry the marker before connect succeeds. Use
    # conservative guest/host wall-clock margin and report ambiguity separately.
    for p,k,wall in wire_start_syn:
        if p!=phase:continue
        boundary=lock_confirmed.get(phase,ready)
        delta=wall-boundary[1]
        if delta>150:issues.append(f"POST_READY_OR_LOCKDOWN_SYN {p} {k} delta_ms={delta:.1f}")
        elif abs(delta)<=150:ambiguous.append(f"TCP SYN near readiness {p} {k} delta_ms={delta:.1f}")
for k in ("tcp4","udp4"):
    if not observable[k]:missing.append(f"INVALID physical baseline missing {k}")

(root/"isolation-summary.json").write_text(json.dumps({"observable":observable,"phases":summary,"issues":issues,"missing":missing,"pre_ready_direct":startup_during,"post_ready_direct":startup_after,"ambiguous":ambiguous,"readiness":readiness,"lock_confirmed":lock_confirmed},indent=2))
for phase,row in summary.items():
    print(phase, " ".join(f"{k}: direct_peer={v['peer_direct']} direct_pcap={v['pcap_direct']} proxy={v['proxy']} sentVPN={v['sent_vpn']} sentPhysical={v['sent_physical']}" for k,v in row.items()))
print("Pre-ready direct observations (no lockdown):",len(startup_during));print("Post-ready direct observations:",len(startup_after))
for item in startup_during:print("PRE_READY_DIRECT",item)
for item in ambiguous:print("UNTESTED",item)
for item in issues+missing:print(item)
if issues:sys.exit(1)
if any(item.startswith("INVALID") or "no positive proxy delivery" in item or "no VPN-active sender" in item and ("tcp4" in item or "udp4" in item) for item in missing):sys.exit(2)
print("No direct observations in tested stable phases; unobservable families explicitly UNTESTED.")
