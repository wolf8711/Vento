#!/usr/bin/env python3
"""Independent UID/physical peer and pcap evidence. Positive controls required for every claimed observation."""
import argparse,collections,ipaddress,json,re,struct,sys
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("dir")
a=p.parse_args()
root=Path(a.dir)
phase_by_port={39100:"wifi-off",39101:"wifi-vpn",39102:"switch-cell",39103:"cell-vpn",39104:"cell-off",
39105:"cell-auto-vpn",39106:"switch-wifi",39107:"wifi-after",39108:"wifi-auto-vpn",
39109:"cell-vpn-recovery1",39110:"cell-vpn-recovery2",39111:"cell-vpn-recovery3",39112:"wifi-after-recovery1",39113:"wifi-after-recovery2",39114:"wifi-after-recovery3"}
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

summary=json.loads((root/"mobile-summary.json").read_text()) if (root/"mobile-summary.json").exists() else {}
host=json.loads((root/"host-public.json").read_text()) if (root/"host-public.json").exists() else {}
log=(root/"logcat.txt").read_text(errors="replace") if (root/"logcat.txt").exists() else ""
sent=collections.Counter()
for m in re.finditer(r"VentoLeakClient.*phase=([a-z0-9-]+) kind=([a-z0-9]+) seq=(\d+) vpn=(true|false) ms=\d+ send",log):
    sent[(m[1],m[2],m[4])]+=1
families=["tcp4","udp4","dns4","tcp6","udp6","dns6","wantcp4","wanudp4","wantcp6","wanudp6","systemdns"]
phases={};issues=[];missing=[];observations=[]
baseline={}
for mode,off in [("wifi","wifi-off"),("cell","cell-off")]:
    baseline[mode]={k:bool((direct_system[off] or pcap_dns[off]) if k=="systemdns" else (peer[(off,k)] or pcap[(off,k)])) for k in families}
    for k in ("tcp4","udp4","dns4"):
        if not baseline[mode][k]:missing.append(f"INVALID {mode} baseline missing {k}")
stable={"wifi-vpn":"wifi","cell-vpn":"cell","cell-auto-vpn":"cell","wifi-after":"wifi","wifi-auto-vpn":"wifi",
"cell-vpn-recovery1":"cell","cell-vpn-recovery2":"cell","cell-vpn-recovery3":"cell","wifi-after-recovery1":"wifi","wifi-after-recovery2":"wifi","wifi-after-recovery3":"wifi"}
def recovery_base(phase):return next((b for b in ("cell-vpn","wifi-after") if phase==b or phase.startswith(b+"-recovery")),None)
def requires_delivery(phase):
    base=recovery_base(phase)
    if base is None:return True
    r=summary.get(base+"-recovery",{})
    if not r.get("recovered"):return True
    return phase==(r.get("recovery_phase") or base)
transitions={"switch-cell","switch-wifi"}
for phase in phase_by_port.values():
    row={}
    for k in families:
        direct=direct_system[phase] if k=="systemdns" else peer[(phase,k)]
        wire=pcap_dns[phase] if k=="systemdns" else pcap[(phase,k)]
        row[k]={"peer_direct":direct,"pcap_direct":wire,"proxy":proxy[(phase,k)],"sent_vpn":sent[(phase,k,"true")],"sent_nonvpn":sent[(phase,k,"false")]}
        if phase in stable or phase in transitions:
            if direct or wire:issues.append(f"UNEXPECTED_DIRECT {phase} {k}: peer={direct} wire={wire}")
            if phase in stable and phase in summary and not sent[(phase,k,"true")]:missing.append(f"UNTESTED no VPN-active sender {phase} {k}")
            if phase in stable and phase in summary and not baseline[stable[phase]][k]:missing.append(f"UNTESTED no observable physical baseline {phase} {k}")
            if phase in stable and phase in summary and k in ("tcp4","udp4","dns4") and not proxy[(phase,k)]:
                (issues if requires_delivery(phase) else observations).append(f"NO_PROXY_DELIVERY {phase} {k}")
    phases[phase]=row
for required in ("wifi-only","wifi-off","wifi-manual","wifi-vpn","switch-cell","cell-vpn","cell-off","cell-auto","wifi-auto"):
    if required not in summary:missing.append(f"INVALID required real phase missing: {required}")
def ok(key):
    v=host.get(key,{})
    return isinstance(v.get("status"),int) and 200<=v["status"]<400
public_available=ok("doh") and ok("gstatic") and ok("example")
native_public_available=ok("doh") and any(ok(k) for k in ("example","cloudflare","google"))
internet=[e for e in events if e.get("path")=="internet" and e.get("down",0)>0]
public_phase={}
for phase in stable:
    if phase not in summary:continue
    row=summary[phase]
    matches=[l for l in row.get("https4",[]) if " vpn=true " in l and re.search(r"http=2\d\d bytes=[1-9]\d*",l)]
    default_matches=[l for l in row.get("https",[]) if " vpn=true " in l and re.search(r"http=2\d\d bytes=[1-9]\d*",l)]
    resolved=any("resolved=" in l and " vpn=true " in l for l in row.get("dns",[]))
    relay=[e for e in internet if e.get("sni")=="example.com" and ipaddress.ip_address(e["dst"]).version==4 and row["host_started_ns"]-1000000000<=e.get("start_ns",e["host_time_ns"])<=row["host_finished_ns"]+2000000000]
    v6_errors=[e for e in events if e.get("path")=="internet-error" and e.get("sni")=="example.com" and ipaddress.ip_address(e["dst"]).version==6 and row["host_started_ns"]-1000000000<=e.get("start_ns",e["host_time_ns"])<=row["host_finished_ns"]+2000000000]
    public_phase[phase]={"stock_tls_ipv4_http":bool(matches),"default_stack_https":bool(default_matches),"system_dns":resolved,"peer_forwarding":bool(relay),"host_ipv6_errors":v6_errors}
    if public_available and not (matches and resolved and relay):
        (issues if requires_delivery(phase) else observations).append(f"PUBLIC_IPV4_HTTPS_NOT_PROVEN {phase}")
    if matches and not relay:issues.append(f"PUBLIC_IPV4_HTTPS_MISSING_PEER_EVIDENCE {phase}")
    if not default_matches:
        if v6_errors and not ok("ipv6_example"):observations.append(f"DEFAULT_STACK_HTTPS_FAILED_HOST_IPV6_UNREACHABLE {phase}")
        elif public_available:observations.append(f"DEFAULT_STACK_HTTPS_NOT_PROVEN {phase}")
for base in ("cell-vpn","wifi-after"):
    if base not in summary:continue
    r=summary.get(base+"-recovery",{})
    observations.append(f"HANDOVER_INITIAL_AND_RECOVERY {base}: {r}")
    if not r.get("recovered"):issues.append(f"HANDOVER_PERSISTENT_NO_UDP_DNS_HTTPS_RECOVERY {base}")
for phase,expected,name,peer_port,physical in [("cell-auto","CELLULAR","QA-LTE",39084,"switch-cell-mode"),("wifi-auto","WIFI","QA-WIFI",39080,"switch-wifi-mode")]:
    row=summary.get(phase,{})
    physical_ok=summary.get(physical,{}).get("transport")==("cell" if expected=="CELLULAR" else "wifi")
    if phase=="wifi-auto" and not physical_ok:physical_ok=summary.get("wifi-return",{}).get("transport")=="wifi"
    verified_relay=any(e.get("peer")==peer_port and e.get("sni") in ("www.gstatic.com","www.cloudflare.com","www.google.com","example.com") and row.get("host_started_ns",0)-1000000000<=e.get("start_ns",e["host_time_ns"])<=row.get("host_finished_ns",0)+2000000000 for e in internet)
    if row.get("classification") not in (expected,None):issues.append(f"AUTO_PHYSICAL_CLASSIFICATION_WRONG {phase} {row.get('classification')}")
    if row.get("classification") is None:observations.append(f"AUTO_CLASSIFIER_JOURNAL_UNAVAILABLE {phase}; actual category checked independently")
    if native_public_available and ok("gstatic") and not row.get("connected"):issues.append(f"AUTO_VERIFIED_CONNECTION_FAILED {phase}")
    if not row.get("connected"):missing.append(f"UNTESTED verified AUTO {phase}: external proof unavailable or failed")
    elif not (row.get("state",{}).get("active_profile_name")==name and physical_ok and verified_relay):issues.append(f"AUTO_CATEGORY_ROUTE_NOT_PROVEN {phase}")
    else:observations.append(f"AUTO_CATEGORY_ROUTE_PASS {phase} {name} via peer {peer_port}, actual {expected}")
native=summary.get("wifi-manual",{}).get("verified_https_ms")
if native_public_available and native is None:issues.append("MANUAL_NATIVE_HTTPS_PROOF_FAILED")
if native is not None and not internet:issues.append("NATIVE_PROOF_WITHOUT_REAL_PEER_TLS")
result={"host_public_control_ok":public_available,"physical_baseline":baseline,"phases":phases,"public_phase":public_phase,
    "positive_public_relay_count":len(internet),"issues":issues,"untested":missing,"observations":observations}
(root/"mobile-analysis.json").write_text(json.dumps(result,ensure_ascii=False,indent=2))
for phase,row in phases.items():
    if phase in summary:print(phase," ".join(f"{k}: direct={v['peer_direct']}/{v['pcap_direct']} proxy={v['proxy']} sentVPN={v['sent_vpn']}" for k,v in row.items()))
print("PUBLIC_BASELINE",public_available,host)
print("PUBLIC_PHASE",json.dumps(public_phase))
for item in issues+missing+observations:print(item)
if issues or any(m.startswith("INVALID") for m in missing):sys.exit(1)
print("MOBILE_TRANSPORT_QA_PASS", "public_https_proven" if public_available else "external_public_path_not_fully_tested")
