"""Diagnostic-only overlay for the isolated fresh IPv6 test.
No fixture verdicts, timing, destinations, or production source changed."""
from pathlib import Path
def edit(path, old, new):
    p=Path(path);s=p.read_text()
    assert s.count(old)==1, (path,old)
    p.write_text(s.replace(old,new))
platform=Path("app/src/main/java/com/vento/vpn/platform")
edit(platform/"NativeProviderGroupPlan.kt",
     '        val group = root.getJSONArray("outbounds").getJSONObject(0)',
     '        root.put("log", JSONObject().put("level", "debug"))\n        val group = root.getJSONArray("outbounds").getJSONObject(0)')
edit(platform/"SingBoxEngine.kt",
     '            addCommand(Libbox.CommandGroup)',
     '            addCommand(Libbox.CommandGroup)\n            addCommand(Libbox.CommandLog)')
edit(platform/"NativeGroupDiagnostics.kt",
     '    override fun writeLogs(messageList: LogIterator?) {}',
     '''    // Extra logging only for the two-peer isolated fixture. No route authority.
    override fun writeLogs(messageList: LogIterator?) {
        if (messageList == null) return
        while (messageList.hasNext()) {
            val text = messageList.next()?.getMessage().orEmpty()
            if (text.contains("urltest") || text.contains("vento-member-")) {
                android.util.Log.i("NativeGroupTrace", text.replace('\\n',' ').replace('\\r',' ').take(360))
            }
        }
    }''')
edit(platform/"NativeGroupDiagnostics.kt",
     '            if (seen == fixtureGroupTags && healthy) fixtureSelection = selected',
     '''            if (seen == fixtureGroupTags && healthy) fixtureSelection = selected
            android.util.Log.i("NativeGroupTrace", "GROUP_SNAPSHOT tcp=$selected udp=$udp healthy=$healthy accepted=${fixtureSelection != null}")''')
host=Path(".github/fixtures/independent-consumer/fresh-v6/native-group-tun-host.py")
edit(host,
     '''            if not (ipv6_canary or ipv4_control) or not up[leaf]:
                s.sendall''',
     '''            if not (ipv6_canary or ipv4_control) or not up[leaf]:
                log(event="selection-trace-reject",leaf=leaf,known=bool(ipv6_canary or ipv4_control),up=up[leaf],family=6 if family==socket.AF_INET6 else 4)
                s.sendall''')
edit(host,
     '''                header(s);time.sleep(.18 if leaf=="A" else .015)
                if up[leaf]:
                    log(event="health",leaf=leaf)
                    respond(s,"204 No Content")
                return''',
     '''                header(s)
                log(event="selection-trace-health",leaf=leaf,stage="request")
                time.sleep(.18 if leaf=="A" else .015)
                if up[leaf]:
                    log(event="health",leaf=leaf)
                    try:
                        respond(s,"204 No Content")
                    except OSError as exc:
                        log(event="selection-trace-health",leaf=leaf,stage="send-error",error=type(exc).__name__)
                        raise
                    log(event="selection-trace-health",leaf=leaf,stage="sent")
                return''')
