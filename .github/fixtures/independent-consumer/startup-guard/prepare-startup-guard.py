"""Ephemeral QA only. Exercise the exact product one-shot guard with a real
provisional SingBoxEngine, and invalidate its persisted source after TUN opens."""
from pathlib import Path
p=Path("app/src/main/java/com/vento/vpn/platform")
t=Path("app/src/androidTest/java/com/vento/vpn/platform/NativeGroupTunFixtureTest.kt")
def once(s,old,new):
    assert s.count(old)==1,old
    return s.replace(old,new)
f=p/"NativeGroupTunService.kt"
s=f.read_text()
old='''check(fixtureSnapshot?.matches(fixtureRecapture?.invoke())==true)
                Log.i("NativeGroupTun","PRODUCT_SOURCE_STAGE worker_revalidated=true")
                telemetry=engine!!.startNativeGroupFixture(plan,checkNotNull(fixturePem))'''
new='''val expected=checkNotNull(fixtureSnapshot)
                check(expected.plan===plan)
                val candidate=checkNotNull(engine)
                val guard=NativeProviderStartupGuard(expected,1L,{1L},{finishing.get()},checkNotNull(fixtureRecapture))
                telemetry=guard.startProvisional({ requested ->
                    check(requested===plan)
                    Log.i("NativeGroupTun","START_GUARD_CLAIMED")
                    candidate.startNativeGroupFixture(requested,checkNotNull(fixturePem)).also {
                        candidate.assertUpstreamSocketsProtected()
                        val until=android.os.SystemClock.elapsedRealtime()+12000
                        while(candidate.currentVpnProbeNetwork()==null && android.os.SystemClock.elapsedRealtime()<until)
                            Thread.sleep(25)
                        check(candidate.currentVpnProbeNetwork()!=null)
                        check(isAlwaysOn && isLockdownEnabled)
                        Log.i("NativeGroupTun","START_GUARD_REAL_TUN_OPEN")
                        checkNotNull(fixtureAfterOpen).invoke()
                    }
                }, {
                    try { candidate.assertUpstreamSocketsProtected() }
                    finally { candidate.stop(); engine=null }
                    check(candidate.currentVpnProbeNetwork()==null)
                    Log.i("NativeGroupTun","START_GUARD_PROVISIONAL_DISPOSED")
                })
                error("Stale provider startup unexpectedly returned")'''
s=once(s,old,new)
s=once(s,"            } catch(t: Throwable) { error=t }", """            } catch(t: Throwable) {
                try { engine?.stop(); engine=null }
                catch(cleanup:Throwable){if(cleanup!==t)t.addSuppressed(cleanup)}
                error=t
            }""")
s=once(s,'''        @Volatile private var fixturePem:String?=null''','''        @Volatile private var fixturePem:String?=null
        @Volatile private var fixtureAfterOpen:(()->Unit)?=null''')
s=once(s,'''recapture:()->NativeProviderSourceSnapshot.Staged?){''','''recapture:()->NativeProviderSourceSnapshot.Staged?, afterOpen:()->Unit){''')
s=once(s,'''fixtureSnapshot=snapshot;fixtureRecapture=recapture;fixturePem=pem''','''fixtureSnapshot=snapshot;fixtureRecapture=recapture;fixturePem=pem;fixtureAfterOpen=afterOpen''')
f.write_text(s)
s=t.read_text()
s=once(s,'''        NativeGroupTunService.reset(initial,pem,::current)''','''        NativeGroupTunService.reset(initial,pem,::current) {
            val key=SubscriptionKey.stable(source)
            synchronized(SubscriptionMutationLock.lock) {
                check(prefs.getLong("refresh_generation_$key",0L)==1L)
                check(prefs.edit().putLong("refresh_generation_$key",2L).commit())
            }
            val refreshed=checkNotNull(current())
            check(!initial.matches(refreshed))
            check(refreshed.plan.config==initial.plan.config)
            Log.i("NativeGroupTun","START_GUARD_REFRESH_PERSISTED revision=2")
        }''')
# Replace only the isolated test. Keep actual DPM and independent consumer
# helper implementations identical to the already verified runtime.
start=s.index("    @Test fun independentLockdown()")
s=s[:start]+'''    @Test fun startupRefreshInvalidates() {
        ensureConsent()
        await("physical default before startup guard",30000) {
            val n=cm.activeNetwork ?: return@await false
            val c=cm.getNetworkCapabilities(n) ?: return@await false
            !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        }
        val physical=checkNotNull(cm.activeNetwork)
        control(null,"/A/on",physical);control(null,"/B/on",physical)
        independentBatch("before","DIRECT")
        policy("ON")
        val intent=Intent(app,NativeGroupTunService::class.java).setAction("vento.fixture.GROUP")
        var primary:Throwable?=null
        try {
            independentBatch("locked-before",null)
            policy("READ")
            installSourcePlan()
            app.startForegroundService(intent)
            assertTrue("provisional startup timeout",NativeGroupTunService.ready.await(25,TimeUnit.SECONDS))
            val failure=checkNotNull(NativeGroupTunService.error)
            assertEquals("Provider selection changed during start",failure.message)
            assertEquals(0,failure.suppressed.size)
            val service=checkNotNull(NativeGroupTunService.instance)
            assertNull(service.network())
            await("provisional TUN was not removed",12000) {
                cm.activeNetwork?.let{cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)}!=true
            }
            Log.i("NativeGroupTun","START_GUARD_STALE_REJECTED")
            policy("READ")
            independentBatch("locked-after",null)
            policy("READ")
        }catch(t:Throwable){primary=t;throw t}
        finally{
            try {
                try { policy("OFF") } finally { app.stopService(intent) }
                assertTrue("stale service stop timeout",NativeGroupTunService.stopped.await(20,TimeUnit.SECONDS))
                NativeGroupTunService.stopError?.let{throw AssertionError("stale engine cleanup",it)}
                await("stale VPN not removed",12000) {
                    cm.activeNetwork?.let{cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)}!=true
                }
            }catch(cleanup:Throwable){if(primary!=null)primary.addSuppressed(cleanup) else throw cleanup}
        }
        independentBatch("after","DIRECT")
        Log.i("NativeGroupTun","START_GUARD_FIXTURE_PASS")
    }
}
'''
t.write_text(s)
