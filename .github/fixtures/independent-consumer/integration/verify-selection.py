"""Additional strict phase gate; original independent traffic/terminal oracle remains required."""
import re
import sys
from pathlib import Path
def check(log):
    a=list(re.finditer(r'GROUP_SELECTION_READY phase=active-a member=vento-member-0$',log,re.M))
    b=list(re.finditer(r'GROUP_SELECTION_READY phase=active-b member=vento-member-1 ms=(\d+)$',log,re.M))
    tcp=list(re.finditer(r'GROUP_TCP_RECOVERED ms=(\d+) selected=(vento-member-[01]|unknown)$',log,re.M))
    assert len(a)==len(b)==len(tcp)==1
    ca=log.index('INDEPENDENT_CANARY phase=active-a kind=TCP')
    cb=log.index('INDEPENDENT_CANARY phase=active-b kind=TCP')
    assert a[0].start()<ca<tcp[0].start()<b[0].start()<cb
    t=int(tcp[0][1]);s=int(b[0][1])
    assert 0<=t<=s<=40000+15000+10000
    print(f"NATIVE_SELECTION_OBSERVED tcp_ms={t} selected_at_check_ms={s} selection_when_tcp_ready={tcp[0][2]}")
if __name__=="__main__":check(Path(sys.argv[1]).read_text())
