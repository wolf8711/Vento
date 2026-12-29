"""Strict exact-family independent UID positive control; not a VPN test."""
import ipaddress
import json
from pathlib import Path
import re
import sys
KINDS=("TCP","UDP","DNS")
HOSTS={4:"10.0.2.2",6:"fec0::2"}

def fields(text):
    pairs=re.findall(r"^INSTRUMENTATION_RESULT: ([^=]+)=([^\r\n]*)\r?$",text,re.M)
    assert len({k for k,_ in pairs})==len(pairs),pairs
    assert re.findall(r"^INSTRUMENTATION_CODE: (-?\d+)\s*$",text,re.M)==["-1"],text
    return dict(pairs)

def verify(directory):
    d=Path(directory)
    pkg=(d/"package-uid.txt").read_text()
    m=re.findall(r"^package:com\.vento\.fixture\.consumer uid:(\d+)\s*$",pkg,re.M)
    assert len(m)==1 and int(m[0])>=10000,pkg
    uid=m[0]
    assert int(uid)!=int((d/"shell-uid.txt").read_text().strip())
    plan=json.loads((d/"plan.json").read_text())
    assert set(plan)=={"4","6"}
    expected=[]
    for f,host in HOSTS.items():
        nonces=plan[str(f)]
        assert set(nonces)==set(KINDS)
        row=fields((d/f"batch-{f}.txt").read_text())
        assert row["uid"]==uid and int(row["pid"])>0,row
        for kind in KINDS:
            prefix=kind+"_"
            want={"uid":uid,"status":"OK","origin":"DIRECT","nonce":nonces[kind],"type":kind,"host":host}
            for k,v in want.items():
                assert row.get(prefix+k)==v,(f,kind,k,row.get(prefix+k),v)
            source=ipaddress.ip_address(row[prefix+"localAddress"].split("%")[0])
            assert source.version==f and not (source.is_unspecified or source.is_loopback or (f==6 and source.ipv4_mapped)),source
            assert 0<int(row[prefix+"localPort"])<=65535,row
            expected.append((f,kind,nonces[kind]))
    assert len({n for _,_,n in expected})==6 and all(re.fullmatch(r"[a-f0-9]{32}",n) for _,_,n in expected)
    records=[json.loads(line) for line in (d/"events.jsonl").read_text().splitlines()]
    assert len(records)==12,records
    assert all(r["leaf"]=="DIRECT" and r["family"] in HOSTS for r in records),records
    actual=[(r["family"],r["type"],r["nonce"]) for r in records if r["event"]=="nonce"]
    assert sorted(actual)==sorted(expected),(actual,expected)
    for f in HOSTS:
        assert sum(r["event"]=="tcp-accept" and r["family"]==f for r in records)==1,records
        assert sorted(r["type"] for r in records if r["event"]=="datagram" and r["family"]==f)==["DNS","UDP"],records
    return "DUAL_STACK_DIRECT_POSITIVE_CONTROL_PASS IPv4+IPv6 TCP UDP raw-DNS; no VPN"

if __name__=="__main__":
    print(verify(sys.argv[1]))
