"""Ephemeral CI checkout ONLY. Never alter installed production app."""
from pathlib import Path
import re
def once(s, old, new):
    assert s.count(old)==1,old
    return s.replace(old,new)

manifest=Path("app/src/main/AndroidManifest.xml")
s=manifest.read_text()
# Only the isolated service may be chosen by Android's always-on start.
pattern=r'<service\s+android:name="\.platform\.VentoVpnService"[^>]*>.*?</service>'
s,n=re.subn(pattern,"",s,flags=re.S)
assert n==1
assert s.count('android:name="android.net.VpnService"')==1
manifest.write_text(s)

service=Path("app/src/main/java/com/vento/vpn/platform/NativeGroupTunService.kt")
s=service.read_text()
s=once(s,'''        val plan = fixturePlan ?: return START_NOT_STICKY
        if (intent?.action != "vento.fixture.GROUP") return START_NOT_STICKY
''','')
s=once(s,'''        instance=this
        Thread {''','''        // System always-on may start before explicit fixture setup.
        // Keep a foreground idle owner, never establish TUN or use a
        // stale plan on an unsolicited restart.
        if (intent?.action != "vento.fixture.GROUP") return START_NOT_STICKY
        val plan = fixturePlan ?: return START_NOT_STICKY
        check(instance==null && engine==null && !finishing.get())
        instance=this
        Thread {''')
s=once(s,'''    fun finishFixture() {''','''    fun parkFixture() {
        check(finishing.compareAndSet(false,true))
        Thread({
            try {
                checkNotNull(engine).stop()
                check(!telemetry.awaitReady(1))
                Log.i("NativeGroupTun","LOCKDOWN_TUN_PARKED")
            } catch(t:Throwable) { stopError=t }
            finally { engine=null; parked.countDown() }
        },"NativeGroupTun-park").start()
    }
    fun finishFixture() {''')
s=once(s,'''        @Volatile var stopped=CountDownLatch(1)''','''        @Volatile var stopped=CountDownLatch(1)
        @Volatile var parked=CountDownLatch(1)''')
service.write_text(s)

test=Path("app/src/androidTest/java/com/vento/vpn/platform/NativeGroupTunFixtureTest.kt")
s=test.read_text()
start=s.index("    @Test fun independentFailover()")
end=s.index("    @Test fun fastest()",start)
t=s[start:end]
t=once(t,"@Test fun independentFailover()", "@Test fun independentLockdown()")
t=once(t,'''        independentBatch("before","DIRECT")''','''        independentBatch("before","DIRECT")
        policy("ON")
        // The policy readback alone is insufficient: use an ordinary
        // separate UID with no exemptions and the independent host oracle.
        assertFalse(cm.activeNetwork?.let{cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)}==true)
        independentBatch("locked-before",null)
        policy("READ")''')
t=once(t,'''            assertTrue(service.noGroupAuthority())''','''            assertTrue(service.noGroupAuthority())
            assertTrue("VPN service is not always-on",service.isAlwaysOn)
            assertTrue("VPN service lockdown absent",service.isLockdownEnabled)
            Log.i("NativeGroupTun","LOCKDOWN_SERVICE_CONFIRMED")
            policy("READ")''')
t=once(t,'''            assertEquals(network,service.network());service.assertProtected()''','''            assertEquals(network,service.network());service.assertProtected()
            assertTrue(service.isAlwaysOn && service.isLockdownEnabled)
''')
# Always remove the isolated policy even if test assertions fail, and do
# not claim success if cleanup failed. Emulator runner also dies on exit.
t=once(t,'''                NativeGroupTunService.instance?.finishFixture() ?: app.stopService(intent)
                assertTrue("independent stop timeout",NativeGroupTunService.stopped.await(20,TimeUnit.SECONDS))
                NativeGroupTunService.stopError?.let{throw AssertionError("independent stop",it)}''','''                try {
                    val running=NativeGroupTunService.instance
                    if(running!=null) {
                        // Do not skip post-stop evidence when an earlier
                        // active transfer failed. Preserve the earlier failure.
                        running.parkFixture()
                        assertTrue("native park timeout",NativeGroupTunService.parked.await(20,TimeUnit.SECONDS))
                        NativeGroupTunService.stopError?.let{throw AssertionError("park failed",it)}
                        await("VPN not removed after park",12000){cm.activeNetwork?.let{cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)}!=true}
                        assertNull(running.network())
                        val always=running.isAlwaysOn
                        val locked=running.isLockdownEnabled
                        Log.i("NativeGroupTun","LOCKDOWN_PARK_SERVICE always=$always locked=$locked")
                        try { policy("READ") } finally { independentBatch("locked-after",null) }
                        // AOSP API29/33/36 caller queries require a running VPN
                        // network. Detached false/false is not the global policy.
                        // Keep strict active-TUN flags; require independent DPM
                        // readback both before and after the blocked probes.
                        assertFalse("VPN unexpectedly re-established after park",cm.activeNetwork?.let{cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)}==true)
                        assertNull(running.network())
                        policy("READ")
                        Log.i("NativeGroupTun","LOCKDOWN_PARK_OBSERVED")
                        assertFalse("detached VPN unexpectedly reports a running always-on owner",always)
                        assertFalse("detached VPN unexpectedly reports a running lockdown owner",locked)
                        Log.i("NativeGroupTun","LOCKDOWN_PARK_CONFIRMED")
                    }
                } finally {
                    try { policy("OFF") } finally { app.stopService(intent) }
                    await("independent VPN not removed",12000){cm.activeNetwork?.let{cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)}!=true}
                    independentBatch("after","DIRECT")
                }
                NativeGroupTunService.stopError?.let{throw AssertionError("independent stop",it)}''')
# Broaden the protected cleanup scope to include ON and its readback.
t=once(t,'''        independentBatch("before","DIRECT")
        policy("ON")''','''        independentBatch("before","DIRECT")
        val intent=Intent(app,NativeGroupTunService::class.java).setAction("vento.fixture.GROUP")
        var primary:Throwable?=null
        try {
        policy("ON")''')
t=once(t,'''        val intent=Intent(app,NativeGroupTunService::class.java).setAction("vento.fixture.GROUP")
        app.startForegroundService(intent)
        var primary:Throwable?=null
        try {''','''        app.startForegroundService(intent)''')
t=once(t,'''        independentBatch("after","DIRECT")
        assertTrue("terminal mismatch: $leafMismatches",leafMismatches.isEmpty())''','''        assertTrue("terminal mismatch: $leafMismatches",leafMismatches.isEmpty())''')
t=once(t,'''        Log.i("NativeGroupTun","INDEPENDENT_CANARY_PASS")''','''        Log.i("NativeGroupTun","INDEPENDENT_CANARY_PASS")
        Log.i("NativeGroupTun","LOCKDOWN_FIXTURE_PASS")''')
# A fresh process in the LOCKDOWN workflow is the only caller.
helper='''    private fun policy(mode:String) {
        val device=UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())
        val result=device.executeShellCommand("am instrument -w -r -e mode $mode com.vento.fixture.admin/.AdminInstrumentation")
        val fields=result.lineSequence().filter{it.startsWith("INSTRUMENTATION_RESULT: ")}
            .map{it.removePrefix("INSTRUMENTATION_RESULT: ").split("=",limit=2)}.filter{it.size==2}.associate{it[0] to it[1]}
        assertTrue("policy invocation failed: $result",result.contains("INSTRUMENTATION_CODE: -1"))
        assertEquals("true",fields["owner"])
        Log.i("NativeGroupTun","LOCKDOWN_POLICY_OBSERVED mode=$mode vpn=${fields["vpn"]} lockdown=${fields["lockdown"]} allowlist=${fields["allowlist"]}")
        if(mode=="OFF"){
            assertEquals("NONE",fields["vpn"]);assertEquals("false",fields["lockdown"])
        }else{
            assertEquals(app.packageName,fields["vpn"]);assertEquals("true",fields["lockdown"])
            assertEquals("0",fields["allowlist"])
        }
        Log.i("NativeGroupTun","LOCKDOWN_POLICY mode=$mode owner=true vpn=${fields["vpn"]} lockdown=${fields["lockdown"]} allowlist=${fields["allowlist"]}")
    }

'''
s=s[:end]+helper+t+s[end:]
s=once(s,'''                        s.startHandshake()
                        probe?.requireCurrent()
                        s.outputStream.write(''','''                        s.startHandshake()
                        Log.i("NativeGroupTun","LOCKDOWN_TLS_STAGE nonce=$nonce stage=handshake protocol=${s.session.protocol}")
                        probe?.requireCurrent()
                        s.outputStream.write(''')
s=once(s,'''                        val response=s.inputStream.bufferedReader().use{it.readText()}
                        assertTrue(response.startsWith("HTTP/1.1 200"))''','''                        Log.i("NativeGroupTun","LOCKDOWN_TLS_STAGE nonce=$nonce stage=request-written")
                        val response=s.inputStream.bufferedReader().use{it.readText()}
                        Log.i("NativeGroupTun","LOCKDOWN_TLS_STAGE nonce=$nonce stage=response-read size=${response.length} ok=${response.startsWith("HTTP/1.1 200")}")
                        assertTrue("TLS fixture response invalid size=${response.length}",response.startsWith("HTTP/1.1 200"))''')
# Record all three actual consumer results before failing the batch, so
# a direct TCP result cannot hide the following UDP/DNS test outcome.
s=once(s,'''        for (kind in kinds) {
            val nonce=nonces.getValue(kind)''','''        val batchFailures=mutableListOf<String>()
        for (kind in kinds) {
            val nonce=nonces.getValue(kind)''')
s=once(s,'''            if(expected==null) {
                assertEquals("$phase $kind should fail without fallback: $result","IO_FAILED",status)
                assertEquals("$phase $kind direct/other response: $result","NONE",origin)
            } else {
                assertEquals("$phase $kind: $result","OK",status)
                assertEquals("$phase $kind: $result",expected,origin)
            }
        }
    }
    @Test fun independentFailover()''','''            if(expected==null) {
                if(status!="IO_FAILED" || origin!="NONE")batchFailures.add("$kind: $status/$origin expected IO_FAILED/NONE")
            } else {
                if(status!="OK" || origin!=expected)batchFailures.add("$kind: $status/$origin expected OK/$expected")
            }
        }
        assertTrue("$phase consumer failures: $batchFailures",batchFailures.isEmpty())
    }
    @Test fun independentFailover()''')
test.write_text(s)
