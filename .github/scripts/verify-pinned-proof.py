import pathlib,sys,json,struct,ipaddress
o=pathlib.Path(sys.argv[1]);s=json.loads((o/"negative-repro-summary.json").read_text());closed=s["closed-virtual-dns"];positive=s["positive-virtual-dns"]
assert not closed["verified"] and closed["proof_settled"]
p=[json.loads(x) for x in (o/"peer.jsonl").read_text().splitlines() if x]
for name,stage in [("closed",closed),("positive",positive)]:
 direct=[x for x in p if stage["start_ns"]<=x.get("host_time_ns",0)<=stage["finish_ns"] and x.get("path")=="direct" and x.get("name") in ("www.cloudflare.com","www.google.com","example.com","www.gstatic.com","cloudflare-dns.com")]
 assert not direct,(name,"physical host DNS",direct)
 print(name,"native status",stage["state"].get("state"),"direct host DNS",len(direct))
if positive["verified"]:
 relay=[x for x in p if x.get("path")=="internet" and x.get("sni")=="www.cloudflare.com" and x.get("start_ns",0)>=positive["start_ns"] and x.get("down",0)>0]
 assert relay,"Actual proxy relay needed for verified positive"
 log=(o/"positive-virtual-dns-diagnostics.txt").read_text()
 assert "inbound DNS packet from 172.19.0.1" in log and "outbound/socks[proxy]" in log
 print("Positive verified: actual native DNS interception and proxy TLS relay")
else:print("Positive safely unverified; no false proof")
b=(o/"physical.pcap").read_bytes();i=24;coverage=[];viol=[]
while i+16<=len(b):
 t,u,cap,wire=struct.unpack_from("<IIII",b,i);i+=16;d=b[i:i+cap];i+=cap;ts=t*1000000000+u*1000
 if len(d)<14:continue
 coverage.append(ts)
 if not any(z["start_ns"]<=ts<=z["finish_ns"] for z in (closed,positive)):continue
 et=int.from_bytes(d[12:14],"big");d=d[14:]
 if et==0x800 and len(d)>=20:proto=d[9];dst=str(ipaddress.IPv4Address(d[16:20]));d=d[(d[0]&15)*4:]
 elif et==0x86dd and len(d)>=40:proto=d[6];dst=str(ipaddress.IPv6Address(d[24:40]));d=d[40:]
 else:continue
 if proto in (6,17) and len(d)>=4 and int.from_bytes(d[2:4],"big")==53 and dst in ("172.19.0.2","fdfe:dcba:9876::2"):viol.append((ts,dst,proto))
assert coverage and min(coverage)<=closed["start_ns"] and max(coverage)>=positive["finish_ns"],"PCAP missing test window"
assert not viol,("Virtual resolver traffic escaped physical interface",viol)
print("Actual physical PCAP full coverage, virtual resolver direct port53 packets",len(viol))
