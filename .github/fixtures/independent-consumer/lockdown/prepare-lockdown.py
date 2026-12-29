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
            service.parkFixture()
            assertTrue("native park timeout",NativeGroupTunService.parked.await(20,TimeUnit.SECONDS))
            NativeGroupTunService.stopError?.let{throw AssertionError("park failed",it)}
            await("VPN not removed after park",12000){cm.activeNetwork?.let{cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)}!=true}
            assertNull(service.network())
            assertTrue("lockdown disappeared with TUN",service.isAlwaysOn && service.isLockdownEnabled)
            policy("READ")
            independentBatch("locked-after",null)
            Log.i("NativeGroupTun","LOCKDOWN_PARK_CONFIRMED")''')
# Always remove the isolated policy even if test assertions fail, and do
# not claim success if cleanup failed. Emulator runner also dies on exit.
t=once(t,'''                NativeGroupTunService.instance?.finishFixture() ?: app.stopService(intent)
                assertTrue("independent stop timeout",NativeGroupTunService.stopped.await(20,TimeUnit.SECONDS))
                NativeGroupTunService.stopError?.let{throw AssertionError("independent stop",it)}''','''                try {
                    val running=NativeGroupTunService.instance
                    if(running!=null && NativeGroupTunService.parked.count!=0L) {
                        running.parkFixture()
                        assertTrue(NativeGroupTunService.parked.await(20,TimeUnit.SECONDS))
                    }
                } finally {
                    try { policy("OFF") } finally { app.stopService(intent) }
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
test.write_text(s)
