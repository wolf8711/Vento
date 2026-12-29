"""After prepare-lockdown.py, generate a separate ephemeral established TCP test.
Unchanged previous stable gate, no production changes. IPv6 stream phase; IPv4 control TLS remains unchanged."""
from pathlib import Path

def once(s,old,new):
    assert s.count(old)==1,old
    return s.replace(old,new)

root=Path(__file__).resolve().parent
p=Path('app/src/androidTest/java/com/vento/vpn/platform/NativeGroupTunFixtureTest.kt')
s=p.read_text()
start=s.index('    @Test fun independentLockdown()')
end=s.index('    @Test fun fastest()',start)
t=s[start:end]
t=once(t,'@Test fun independentLockdown()', '@Test fun independentStreamLockdown()')
t=once(t,'        independentBatch("before","DIRECT")', '''        StreamControl().use { stream ->
        stream.step("before-open","old-direct","open","DIRECT")
        stream.step("before-confirm","old-direct","pulse","DIRECT")''')
t=once(t,'        independentBatch("locked-before",null)', '''        stream.step("locked-before","old-direct","pulse","NONE")
        stream.step("locked-fresh","blocked-start","open","NONE")''')
t=once(t,'            independentBatch("active-a","A")','''            stream.step("active-a-open","old-a","open","A")
            stream.step("active-a-confirm","old-a","pulse","A")''')
t=once(t,'            independentBatch("active-b","B")','''            stream.step("failed-a","old-a","pulse","NONE")
            stream.step("active-b-open","old-b","open","B")
            stream.step("active-b-confirm","old-b","pulse","B")''')
t=once(t,'            independentBatch("all-down",null)','''            stream.step("all-down-old-b","old-b","pulse","NONE")
            stream.step("all-down-fresh","blocked-all","open","NONE")''')
t=once(t,'try { policy("READ") } finally { independentBatch("locked-after",null) }','''try { policy("READ") } finally {
                            stream.step("park-old-b","old-b","pulse","NONE")
                            stream.step("park-old-direct","old-direct","pulse","NONE")
                            stream.step("park-fresh","blocked-park","open","NONE")
                        }''')
t=once(t,'                    independentBatch("after","DIRECT")','''                    stream.step("after-open","new-direct","open","DIRECT")
                    stream.step("after-confirm","new-direct","pulse","DIRECT")''')
t=once(t,'''        Log.i("NativeGroupTun","INDEPENDENT_CANARY_PASS")
        Log.i("NativeGroupTun","LOCKDOWN_FIXTURE_PASS")''','''        }
        Log.i("NativeGroupTun","STREAM_FIXTURE_PASS")''')
s=s[:end]+(root/'stream-helper.kt.txt').read_text()+t+s[end:]
p.write_text(s)

# Ephemeral host script uses the exact previous peer implementation. Extend only
# its local canary TCP port and keep the original event stream separate.
source=root.parent/'staged/native-group-tun-host.py'
h=source.read_text()
h=once(h,'from canary_relay import associate, backend','from canary_relay import associate, backend\nfrom stream_canary import start_streams, BASE_PORT')
h=once(h,'out, cert, key, canary_events = sys.argv[1:]','out, cert, key, canary_events, stream_events = sys.argv[1:]')
h=once(h,'b"\\x05\\x01\\x00\\x01",b"\\x05\\x03','b"\\x05\\x01\\x00\\x01",b"\\x05\\x01\\x00\\x04",b"\\x05\\x03')
h=once(h,'if host!="10.0.2.2" or port not in (38090,38091,38101) or not up[leaf]:','if not ((host=="10.0.2.2" and port in (38090,38091,38101)) or (host=="fec0::2" and port==BASE_PORT)) or not up[leaf]:')
h=once(h,'target=backend(leaf,host,port,False) if port==38101 else ("127.0.0.1",38092 if leaf=="A" else 38093)', '''target=("::1", BASE_PORT+(10 if leaf=="A" else 20)) if port==BASE_PORT else (backend(leaf,host,port,False) if port==38101 else ("127.0.0.1",38092 if leaf=="A" else 38093))''')
# Keep old active stream across several commands, but still stop immediately on
# peer-down when readable, or poll every 200ms for explicit withdrawal.
h=once(h,'readable,_,_=select.select([s,dst],[],[],5)', '''readable,_,_=select.select([s,dst],[],[],.2 if port==BASE_PORT else 5)
                    if port==BASE_PORT and not readable and up[leaf]:continue''')
h=once(h,'log(event="socks",leaf=leaf,peer=list(self.client_address),backend=list(dst.getsockname()))','log(event="socks",leaf=leaf,peer=list(self.client_address),backend=list(dst.getsockname()))\n                if port==BASE_PORT: log(event="ipv6-stream-relay",leaf=leaf,requested=host,port=port,backend=list(dst.getpeername()))')
h=once(h,'canary_servers=start_origins(canary_events)','canary_servers=start_origins(canary_events)\nstream_servers=start_streams(stream_events)')
(root/'generated-stream-host.py').write_text(h)
