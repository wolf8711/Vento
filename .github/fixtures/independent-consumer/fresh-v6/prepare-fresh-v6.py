"""Generate separate fresh IPv6 consumer fixture, never modify baseline gates.
Old-socket pre-TUN leak remains a failed gate."""
from pathlib import Path
import shutil
base=Path(".github/fixtures/independent-consumer")
dst=base/"fresh-v6"
shutil.copyfile(dst/"CanaryInstrumentation.java",base/"CanaryInstrumentation.java")
def once(s,old,new):
    assert s.count(old)==1,old
    return s.replace(old,new)
# The upstream proxy and control are IPv4 loopback; only the canary backend
# is IPv6, fixed host+three ports. No domain/fragment/arbitrary target.
s=(base/"staged/canary_relay.py").read_text()
s=once(s,"IPv4 only in this test stage.","IPv6 canary backend, IPv4 control.")
s=once(s,"host != HOST","host != 'fec0::2'")
s=once(s,"return '127.0.0.1', port+OFFSETS[leaf]","return '::1', port+OFFSETS[leaf]")
s=once(s,"b'\\x00\\x00\\x00\\x01'+socket.inet_aton(host)","b'\\x00\\x00\\x00\\x04'+socket.inet_pton(socket.AF_INET6,host)")
s=once(s,'''    # No fragments, domains, IPv6 or wildcard destinations accepted.
    if len(data)<11 or data[:4]!=b'\\x00\\x00\\x00\\x01':
        raise ValueError('bad SOCKS UDP datagram')
    return socket.inet_ntoa(data[4:8]),struct.unpack('!H',data[8:10])[0],data[10:]''','''    # Only complete numeric IPv6 canary destinations, never mapped IPv4.
    if len(data)<23 or data[:4]!=b'\\x00\\x00\\x00\\x04':
        raise ValueError('bad SOCKS UDP datagram')
    return socket.inet_ntop(socket.AF_INET6,data[4:20]),struct.unpack('!H',data[20:22])[0],data[22:]''')
s=once(s,"with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as peer:","with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as peer:")
s=once(s,"emit('backend-sent',target_port=dst)","emit('backend-sent',target_port=dst,family=6)")
s=once(s,"emit('backend-received',target_port=dst,size=len(response))","emit('backend-received',target_port=dst,size=len(response),family=6)")
(dst/"canary_relay.py").write_text(s)
s=(base/"staged/native-group-tun-host.py").read_text()
s=once(s,'''if request not in (b"\\x05\\x01\\x00\\x01",b"\\x05\\x03\\x00\\x01",b"\\x05\\x03\\x00\\x04"):return''',
'''if request not in (b"\\x05\\x01\\x00\\x01",b"\\x05\\x01\\x00\\x04",b"\\x05\\x03\\x00\\x01",b"\\x05\\x03\\x00\\x04"):return''')
s=once(s,'''            if host!="10.0.2.2" or port not in (38090,38091,38101) or not up[leaf]:''','''            ipv6_canary=family==socket.AF_INET6 and host=="fec0::2" and port==38101
            ipv4_control=family==socket.AF_INET and host=="10.0.2.2" and port in (38090,38091)
            if not (ipv6_canary or ipv4_control) or not up[leaf]:''')
s=once(s,'''                log(event="socks",leaf=leaf,peer=list(self.client_address),backend=list(dst.getsockname()))''','''                if ipv6_canary:
                    log(event="ipv6-canary-relay",leaf=leaf,host=host,port=port,
                        family=6,backend=list(dst.getpeername()))
                log(event="socks",leaf=leaf,peer=list(self.client_address),backend=list(dst.getsockname()))''')
# Native SOCKS5 sends the IPv6 unspecified address :: with port 0 for
# IPv6 packet association. It is a control hint, not a destination.
# Keep the established IPv4 and ::1 control hints and exact datagram gate.
s=once(s,'accepted=host in ("0.0.0.0","::1") and port==0 and up[leaf]',
       'accepted=host in ("0.0.0.0","::1","::") and port==0 and up[leaf]')
(dst/"native-group-tun-host.py").write_text(s)
# Preserve prior stable DPM phases, per-UID actual native TLS and host oracle.
p=Path("app/src/androidTest/java/com/vento/vpn/platform/NativeGroupTunFixtureTest.kt")
s=p.read_text()
s=once(s,"-e host 10.0.2.2 -e type BATCH","-e host fec0::2 -e type BATCH")
s=once(s,'''            assertEquals("10.0.2.2",fields["${kind}_host"])''','''            assertEquals("fec0::2",fields["${kind}_host"])''')
s=once(s,'''            val origin=fields["${kind}_origin"] ?: "NONE"
            Log.i("NativeGroupTun","INDEPENDENT_CANARY phase=$phase kind=$kind nonce=$nonce uid=$uid status=$status origin=$origin stage=${fields["${kind}_stage"]}")''','''            val origin=fields["${kind}_origin"] ?: "NONE"
            val source=fields["${kind}_localAddress"]?.substringBefore('%') ?: "NONE"
            val sourcePort=fields["${kind}_localPort"]?.toIntOrNull() ?: 0
            Log.i("NativeGroupTun","INDEPENDENT_CANARY phase=$phase kind=$kind nonce=$nonce uid=$uid status=$status origin=$origin stage=${fields["${kind}_stage"]} src=$source sport=$sourcePort")
            if(status != "OK") {
                val error=fields["${kind}_error"] ?: "NONE"
                val detail=(fields["${kind}_message"] ?: "NONE").replace('\\n',' ').replace('\\r',' ').take(200)
                Log.i("NativeGroupTun","CANARY_FAILURE_DETAIL phase=$phase kind=$kind error=$error detail=$detail")
            }
            if(expected!=null) {
                val numeric=source.takeIf{it.contains(':')}?.let{java.net.InetAddress.getByName(it)}
                val address=numeric as? java.net.Inet6Address
                val correct=address!=null && if(expected=="DIRECT")
                    address.address.copyOfRange(0,8).contentEquals(byteArrayOf(0xfe.toByte(),0xc0.toByte(),0,0,0,0,0,0))
                    else address==java.net.InetAddress.getByName("fdfe:dcba:9876::1")
                if(!correct || sourcePort !in 1..65535)
                    batchFailures.add("$kind: wrong IPv6 source or local port: $source/$sourcePort")
            }''')
p.write_text(s)

# Preserve exact original oracle checks and add IPv6 family/source/relay checks.
s=(base/"lockdown/verify-lockdown.py").read_text()
s=once(s,"test only, IPv4.","test only, fresh IPv6.")
s=once(s,"import collections,json,re,sys","import collections,json,re,sys,ipaddress")
s=once(s,"expected.add((kind,nonce,leaf,4))","expected.add((kind,nonce,leaf,6))")
s=once(s,"leaf,4,kind)","leaf,6,kind)")
s=once(s,"    observed=[",r'''    reads=re.findall(r"INDEPENDENT_CANARY phase=([\w-]+) kind=(\w+) nonce=([0-9a-f]{32}) uid=\d+ status=\w+ origin=\w+ stage=\S+ src=(\S+) sport=(\d+)",log)
    assert len(reads)==21 and {(p,k,n) for p,k,n,*_ in reads}=={(p,k,n) for p,k,n,*_ in matches}
    for phase,kind,nonce,src,port in reads:
        leaf=PHASES[phase]
        if leaf=="NONE":continue
        source=ipaddress.ip_address(src)
        assert source.version==6 and not source.ipv4_mapped and 0<int(port)<=65535,(phase,kind,src,port)
        if leaf=="DIRECT":
            assert source in ipaddress.ip_network("fec0::/64"),source
        else:
            assert source==ipaddress.ip_address("fdfe:dcba:9876::1"),source
    relays=[p for p in peers if p["event"]=="ipv6-canary-relay"]
    assert len(relays)==2 and {p["leaf"] for p in relays}=={"A","B"}
    for r in relays:
        assert r["family"]==6 and r["host"]=="fec0::2" and r["port"]==38101
        assert r["backend"][:2]==["::1",38111 if r["leaf"]=="A" else 38121]
    for stage in ("backend-sent","backend-received"):
        trace=[p for p in peers if p["event"]=="udp-relay-trace" and p["stage"]==stage]
        assert len(trace)==4 and {(p["leaf"],p["target_port"],p["family"]) for p in trace}=={(leaf,port,6) for leaf in ("A","B") for port in (38102,38103)},trace
    observed=[''')
(dst/"verify-fresh-v6.py").write_text(s)
