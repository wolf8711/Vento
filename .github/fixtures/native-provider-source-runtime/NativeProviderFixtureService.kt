package com.vento.vpn.platform

import android.app.Activity
import com.vento.vpn.core.profile.VpnSubscriptionParser
import com.vento.vpn.core.routing.AppRoutingSettings
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.Network
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.net.InetAddress
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.DatagramSocket
import java.net.DatagramPacket
import java.net.SocketTimeoutException
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class NativeProviderFixtureConsentActivity : Activity()

/** Copied into the isolated CI APK only. Never included in delivered Android builds. */
class NativeProviderFixtureService : VpnService() {
    private val cancelling=AtomicBoolean(false)
    @Volatile private var engine: SingBoxEngine?=null
    @Volatile private var telemetry: NativeGroupDiagnostics?=null

    /** Android package-manager rejection must abort before an unpublished builder is established. */
    private fun verifyNativeAppRoutingGuard() {
        val valid = packageName
        val missing = "com.vento.fixture.missing.p" + UUID.randomUUID().toString().replace("-", "")
        check(runCatching { packageManager.getApplicationInfo(missing,0) }.exceptionOrNull() is android.content.pm.PackageManager.NameNotFoundException) { "Missing fixture package unexpectedly visible" }
        for (exclude in listOf(false, true)) {
            fun apply(builder: Builder, packages: List<String>) = NativeAppRoutingGuard.configure(
                if (exclude) emptyList() else packages,
                if (exclude) packages else emptyList(),
                verifyInstalled = { packageManager.getApplicationInfo(it, 0) },
                allow = { builder.addAllowedApplication(it) },
                disallow = { builder.addDisallowedApplication(it) }
            )
            try { apply(Builder(), listOf(valid)) } catch (t:Throwable) {
                throw IllegalStateException("Fixture installed application rejected, exclude=$exclude type=${t.javaClass.simpleName}",t)
            }
            val raw=runCatching {
                if (exclude) Builder().addDisallowedApplication(missing) else Builder().addAllowedApplication(missing)
            }
            android.util.Log.i("ProviderRuntimeFixture", "NATIVE_APP_ROUTING_RAW_PLATFORM exclude=$exclude missing_accepted=${raw.isSuccess}")
            val unpublished = Builder()
            val rejected = runCatching { apply(unpublished, listOf(valid, missing)) }.exceptionOrNull()
            check(rejected is IllegalStateException && rejected.cause == null &&
                rejected.message == "Не удалось применить маршрутизацию приложений VPN") {
                "Fixture absent application result exclude=$exclude type=${rejected?.javaClass?.simpleName} cause=${rejected?.cause?.javaClass?.simpleName} messageMatches=${rejected?.message == "Не удалось применить маршрутизацию приложений VPN"}"
            }
            // No establish() for the rejected builder. The subsequently opened parked TUN
            // uses a new independent builder, so the valid prefix cannot become policy.
        }
        android.util.Log.i("ProviderRuntimeFixture", "NATIVE_APP_ROUTING_GUARD_PASS valid=2 missing_rejected=2 unpublished=2")
        // Preserve the saved selection across store instances, even when an
        // installed application disappears. Only an explicit edit removes it.
        val store = com.vento.vpn.core.routing.AppRoutingStore(this)
        val before = store.load()
        try {
            for (mode in listOf(com.vento.vpn.core.routing.AppRoutingMode.INCLUDE,
                com.vento.vpn.core.routing.AppRoutingMode.EXCLUDE)) {
                val wanted = before.copy(mode=mode, packages=setOf(valid, missing))
                store.save(wanted)
                check(com.vento.vpn.core.routing.AppRoutingStore(this).load() == wanted)
                store.save(wanted.copy(packages=setOf(valid)))
                check(com.vento.vpn.core.routing.AppRoutingStore(this).load() == wanted.copy(packages=setOf(valid)))
            }
            android.util.Log.i("ProviderRuntimeFixture", "NATIVE_APP_ROUTING_STORE_PASS preserved=2 explicit_removed=2")
            val prefs = getSharedPreferences("vento_app_routing", MODE_PRIVATE)
            val entry = VpnSubscriptionParser.parseDetailed("socks://10.0.2.2:38083#invalid-routing-fixture").entries.single().second
            for (kind in listOf("mode", "cidr")) {
                store.save(before.copy(mode=com.vento.vpn.core.routing.AppRoutingMode.INCLUDE, packages=setOf(valid)))
                val corrupted = if (kind == "mode") prefs.edit().putString("mode", "fixture-unknown-mode")
                    else prefs.edit().putString("proxy_cidrs", "192.0.2.0/99")
                check(corrupted.commit())
                val raw = prefs.all
                val invalid = com.vento.vpn.core.routing.AppRoutingStore(this).load()
                check(!invalid.valid && prefs.all == raw)
                val owner = SingBoxEngine(this,onProtectionFailed={cancelling.set(true)},onStopped={cancelling.set(true)})
                val failure = runCatching { owner.startProfile(entry,fullRoute=true,appRouting=invalid) }.exceptionOrNull()
                check(failure is IllegalStateException && failure.message == "Повреждены правила маршрутизации VPN. Проверьте настройки.")
                check(prefs.all == raw)
                check(store.resetInvalid() == com.vento.vpn.core.routing.AppRoutingSettings())
                check(com.vento.vpn.core.routing.AppRoutingStore(this).load() == com.vento.vpn.core.routing.AppRoutingSettings())
                val restored = before.copy(mode=com.vento.vpn.core.routing.AppRoutingMode.EXCLUDE, packages=setOf(valid))
                store.save(restored)
                check(store.resetInvalid() == restored && store.load() == restored)
            }
            android.util.Log.i("ProviderRuntimeFixture", "NATIVE_APP_ROUTING_CORRUPT_PASS rejected=2 untouched=2 explicit_reset=2 valid_preserved=2")
        } finally { store.save(before) }

    }

    // Fixture-only, observes fixed synthetic socket contexts on the native log stream.
    private class SplitTrace : io.nekohasekai.libbox.CommandClientHandler {
        private val contexts=mutableSetOf<String>()
        private var count=0
        override fun connected() {}
        override fun disconnected(message:String) {}
        override fun clearLogs() {}
        override fun setDefaultLogLevel(level:Int) {}
        override fun initializeClashMode(modeList:io.nekohasekai.libbox.StringIterator?,currentMode:String?) {}
        override fun updateClashMode(newMode:String?) {}
        override fun writeStatus(message:io.nekohasekai.libbox.StatusMessage?) {}
        override fun writeGroups(groups:io.nekohasekai.libbox.OutboundGroupIterator?) {}
        override fun writeOutbounds(outbounds:io.nekohasekai.libbox.OutboundGroupItemIterator?) {}
        override fun writeDNSQuery(query:io.nekohasekai.libbox.DnsQuery?) {}
        override fun writeConnectionEvents(message:io.nekohasekai.libbox.ConnectionEvents?) {}
        @Synchronized override fun writeLogs(messageList:io.nekohasekai.libbox.LogIterator?) {
            if(messageList==null)return
            try {
                while(messageList.hasNext() && count<80) {
                    val message=messageList.next().getMessage().orEmpty()
                    val id=Regex("\\[([0-9]{1,20}) ").find(message)?.groupValues?.get(1)
                    val synthetic=message.contains("10.0.2.2:38097")||message.contains("10.0.2.2:38083")
                    if(synthetic && id!=null && contexts.size<12)contexts.add(id)
                    if(!synthetic && (id==null || id !in contexts))continue
                    android.util.Log.i("ProviderRuntimeFixture","NATIVE_SPLIT_TRACE "+message.take(300));count++
                }
            }catch(t:Throwable){android.util.Log.i("ProviderRuntimeFixture","NATIVE_SPLIT_TRACE unavailable")}
        }
    }

    override fun onStartCommand(intent:Intent?, flags:Int, startId:Int):Int {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel("native-source-fixture","Native source fixture",NotificationManager.IMPORTANCE_LOW))
        startForeground(552,Notification.Builder(this,"native-source-fixture")
            .setSmallIcon(android.R.drawable.stat_sys_warning).setContentTitle("Isolated provider runtime").build())
        // Device owner may request an unsolicited start. Do NOT activate any
        // provider plan without the exact in-memory, one-use fixture request.
        if(intent?.action=="vento.fixture.SPLIT_ROUTING") {
            val split=splitRequest ?: return START_NOT_STICKY
            check(instance==null && engine==null)
            instance=this;splitRequest=null
            Thread({
                val diagnostics=com.vento.vpn.core.diagnostics.DiagnosticsStore(this)
                val oldDetailed=diagnostics.detailedNativeLogs()
                var traceClient:io.nekohasekai.libbox.CommandClient?=null
                try {
                    diagnostics.setDetailedNativeLogs(true)
                    check(split.readback())
                    val entry=VpnSubscriptionParser.parseDetailed("socks://10.0.2.2:38083#split-fixture").entries.single().second
                    val owner=SingBoxEngine(this,onProtectionFailed={cancelling.set(true)},onStopped={cancelling.set(true)})
                    engine=owner
                    val config = org.json.JSONObject(com.vento.vpn.core.protocol.ProtocolSingBoxConfig.create(
                        entry, fullRoute=true, appRouting=split.routing))
                    check(config.getJSONArray("inbounds").getJSONObject(0).getString("stack")=="gvisor")
                    owner.startProfile(entry,fullRoute=true,appRouting=split.routing)
                    android.util.Log.i("ProviderRuntimeFixture","NATIVE_SPLIT_STACK product=gvisor")
                    val opts=io.nekohasekai.libbox.CommandClientOptions().apply {
                        addCommand(io.nekohasekai.libbox.Libbox.CommandLog)
                        setStatusInterval(250_000_000L)
                    }
                    val trace=io.nekohasekai.libbox.CommandClient(SplitTrace(),opts)
                    traceClient=trace;trace.connect()
                    check(!isLockdownEnabled && isAlwaysOn && split.readback())
                    owner.assertUpstreamSocketsProtected()
                    ready.countDown()
                    while(!cancelling.get()) {owner.assertUpstreamSocketsProtected();Thread.sleep(100)}
                    owner.assertUpstreamSocketsProtected()
                } catch(t:Throwable) { error=t;android.util.Log.e("ProviderRuntimeFixture","SPLIT_WORKER_ERROR",t) }
                finally {
                    runCatching {traceClient?.disconnect()}
                    diagnostics.setDetailedNativeLogs(oldDetailed)
                    try{engine?.stop()}catch(t:Throwable){stopError=t}
                    finally{engine=null;ready.countDown();parked.countDown()}
                }
            },"NativeSplitFixture-worker").start()
            return START_NOT_STICKY
        }
        if(intent?.action!="vento.fixture.NATIVE_PROVIDER")return START_NOT_STICKY
        val source=request ?: return START_NOT_STICKY
        check(instance==null && engine==null)
        instance=this
        request=null
        Thread({
            try {
                // Capture public VpnService policy flags before starting any
                // native engine. The device owner independently confirms
                // package, lockdown and empty exemption list; these readings
                // must not be conflated with a running TUN.
                check(source.readback()) { "Independent prestart policy missing" }
                prestartPublicPolicy=observePublicPolicy(source.phasePrefix+"before_establish")
                check(source.guard.isCurrent())
                verifyNativeAppRoutingGuard()
                val owner=SingBoxEngine(this,onProtectionFailed={cancelling.set(true)},onStopped={cancelling.set(true)})
                engine=owner
                val stream=NativeProviderParkedOwner.handover(
                    sourceCurrent={ source.guard.isCurrent() && !cancelling.get() },
                    independentPolicyCurrent=source.readback,
                    acquire={
                        Builder().setSession("Vento fixture · parked")
                            .setMtu(1500).setBlocking(false)
                            .addAddress(PARK_IPV4,30).addAddress(PARK_IPV6,126)
                            .addRoute("0.0.0.0",0).addRoute("::",0)
                            .establish() ?: error("Parked TUN establish failed")
                    },
                    verifyParked={ descriptor ->
                        val network=awaitParkedNetwork(source)
                        val policy=observePublicPolicy(source.phasePrefix+"parked")
                        check(policy.alwaysOn==true && policy.lockdown==true && source.readback())
                        witnessParkedUdp(descriptor,network,source)
                        source.rendezvous("parked")
                    },
                    replaceAndVerify={
                        check(source.guard.isCurrent() && source.readback() && isAlwaysOn && isLockdownEnabled)
                        // Independent DPM remains mandatory. Keep the parked
                        // descriptor owned until the exact native replacement.
                        owner.startStagedProviderPlan(source.guard) { !cancelling.get() && source.readback() }.also {
                            val active=checkNotNull(owner.currentVpnProbeNetwork())
                            val lp=checkNotNull(getSystemService(ConnectivityManager::class.java).getLinkProperties(active))
                            check(lp.linkAddresses.none{a-> a.address==InetAddress.getByName(PARK_IPV4) ||
                                a.address==InetAddress.getByName(PARK_IPV6)})
                            check(source.readback() && isAlwaysOn && isLockdownEnabled)
                            android.util.Log.i("ProviderRuntimeFixture","PROVIDER_PARK_HANDOVER native_replaced=true lockdown=true no_forwarder=true"+source.logSuffix)
                            source.rendezvous("replacement")
                        }
                    })
                check(owner.currentVpnProbeNetwork()!=null && isAlwaysOn && isLockdownEnabled)
                telemetry=stream
                val published=CountDownLatch(1)
                Handler(Looper.getMainLooper()).post {
                    try {
                        check(!cancelling.get() && isAlwaysOn && isLockdownEnabled &&
                            owner.currentVpnProbeNetwork()!=null && stream.isCurrent())
                        check(source.guard.publishSourceBoundOnce { sourcePublished=true })
                    } catch(t:Throwable) { error=t; cancelling.set(true) }
                    finally { published.countDown() }
                }
                check(published.await(10,TimeUnit.SECONDS))
                error?.let{throw it}
                ready.countDown()
                // An updated/deleted source is not authorization to run its
                // newly published plan. Retire this provisional runtime.
                while(!cancelling.get() && source.guard.isCurrent() &&
                    isAlwaysOn && isLockdownEnabled && stream.isCurrent())Thread.sleep(100)
                sourceRetired=!source.guard.isCurrent()
            } catch(t:Throwable){
                error=t
                android.util.Log.e("ProviderRuntimeFixture", "PROVIDER_FIXTURE_WORKER_ERROR", t)
            }
            finally {
                try { engine?.stop() } catch(t:Throwable){ stopError=t }
                finally {
                    telemetry=null;engine=null;ready.countDown();parked.countDown()
                }
            }
        },"NativeProviderFixture-worker").start()
        return START_NOT_STICKY
    }
    private fun awaitParkedNetwork(source:Request):Network {
        val cm=getSystemService(ConnectivityManager::class.java)
        val v4=InetAddress.getByName(PARK_IPV4); val v6=InetAddress.getByName(PARK_IPV6)
        val deadline=SystemClock.elapsedRealtime()+4000
        while(SystemClock.elapsedRealtime()<deadline){
            check(source.guard.isCurrent() && !cancelling.get())
            val network=cm.allNetworks.singleOrNull { n ->
                val caps=cm.getNetworkCapabilities(n)
                val lp=cm.getLinkProperties(n)
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true &&
                    lp!=null && lp.linkAddresses.any{it.address==v4} &&
                    lp.linkAddresses.any{it.address==v6} &&
                    lp.routes.any{it.isDefaultRoute && it.destination.address is Inet4Address} &&
                    lp.routes.any{it.isDefaultRoute && it.destination.address is Inet6Address}
            }
            if(network!=null && isAlwaysOn && isLockdownEnabled)return network
            Thread.sleep(50)
        }
        error("Parked VPN route/lockdown not observed")
    }

    /** Test-only: the parked descriptor is a packet sink, not a forwarder.
     * Observe an exact UDP datagram in its own TUN and prove no echo returns.
     * Never reach the actual peer through a bypass or protected socket. */
    private fun witnessParkedUdp(descriptor:ParcelFileDescriptor,network:Network,source:Request){
        val sender=InetAddress.getByName(PARK_IPV4)
        val target=InetAddress.getByAddress(byteArrayOf(10,0,2,2))
        val nonce=UUID.randomUUID().toString().replace("-","")
        val payload=("VENTO-PARK:"+nonce).toByteArray(Charsets.US_ASCII)
        DatagramSocket(null as java.net.SocketAddress?).use { socket ->
            network.bindSocket(socket)
            socket.bind(InetSocketAddress(sender,0))
            socket.connect(InetSocketAddress(target,38095))
            check(socket.localAddress==sender && source.guard.isCurrent() && isAlwaysOn && isLockdownEnabled)
            socket.send(DatagramPacket(payload,payload.size))
            val deadline=SystemClock.elapsedRealtime()+2500
            val fd=descriptor.fileDescriptor
            val raw=ByteArray(32768)
            var seen=false
            while(SystemClock.elapsedRealtime()<deadline && !seen){
                check(source.guard.isCurrent() && !cancelling.get() && isAlwaysOn && isLockdownEnabled)
                val poll=StructPollfd().apply{this.fd=fd;events=OsConstants.POLLIN.toShort()}
                if(Os.poll(arrayOf(poll),100)<=0)continue
                val count=Os.read(fd,raw,0,raw.size)
                if(count<28 || (raw[0].toInt() and 0xf0)!=0x40 || raw[9].toInt()!=17)continue
                val header=(raw[0].toInt() and 0x0f)*4
                if(header<20 || count!=header+8+payload.size)continue
                if(!raw.copyOfRange(12,16).contentEquals(sender.address) ||
                    !raw.copyOfRange(16,20).contentEquals(target.address))continue
                fun u16(offset:Int)=((raw[offset].toInt() and 255) shl 8) or (raw[offset+1].toInt() and 255)
                if(u16(header)!=socket.localPort || u16(header+2)!=38095 || u16(header+4)!=payload.size+8)continue
                seen=raw.copyOfRange(header+8,count).contentEquals(payload)
                // No write or relay of any packet, including the witness.
            }
            check(seen) { "Exact parked IPv4 UDP packet not observed" }
            socket.soTimeout=400
            try {
                socket.receive(DatagramPacket(ByteArray(128),128))
                error("Unexpected parked UDP response")
            }catch(_:SocketTimeoutException){ /* expected */ }
            android.util.Log.i("ProviderRuntimeFixture","PROVIDER_PARK_SINK nonce=$nonce exact_udp=true ipv4_default=true ipv6_default=true echo=false"+source.logSuffix)
        }
    }

    fun network():Network?=engine?.currentVpnProbeNetwork()
    fun noGroupAuthority():Boolean {
        val owner=engine?:return false
        val network=owner.currentVpnProbeNetwork()?:return false
        return owner.captureLanSharingConfig()==null && owner.capturePinnedVpnTransport(network){true}==null
    }
    internal fun probe(network:Network,target:InetAddress,port:Int)=checkNotNull(engine).openStagedGroupProbe(network,target,port)
    internal fun udpFixture(network:Network,nonce:String)=checkNotNull(engine).stagedUdpFixture(network,nonce)
    internal fun heldUdpFixture(network:Network,nonce:String,ready:(NativeGroupTerminalWitness.Tuple)->Unit)=
        checkNotNull(engine).stagedUdpFixture(network,nonce,ready)
    internal fun terminal(tuple:NativeGroupTerminalWitness.Tuple)=checkNotNull(telemetry).awaitClosed(tuple)
    // Primitive array crosses the separate optimized instrumentation APK.
    // Do not expose an R8-obfuscated implementation class to the test APK.
    internal fun freezeLive(tuple:NativeGroupTerminalWitness.Tuple, expected:String):IntArray {
        val live=checkNotNull(telemetry).freezeFixtureLive(tuple)
        return intArrayOf(live.events,live.zeroByteEvents,live.zeroByteMembers.size,live.otherMembers.size,
            live.zeroByteMembers.count { it!=expected },live.otherMembers.count { it!=expected })
    }
    fun requestStop(){cancelling.set(true)}
    override fun onDestroy(){requestStop();instance=null;super.onDestroy()}
    internal fun observePublicPolicy(phase:String):PublicPolicy {
        val observation=PublicPolicy(
            runCatching { isAlwaysOn }.getOrNull(),
            runCatching { isLockdownEnabled }.getOrNull())
        android.util.Log.i("ProviderRuntimeFixture",
            "PUBLIC_LOCKDOWN phase=$phase always_on=${observation.alwaysOn ?: "unknown"} lockdown=${observation.lockdown ?: "unknown"}")
        return observation
    }
    internal class Request(
        val guard:NativeProviderStartupGuard,
        val phasePrefix:String="",
        val rendezvous:(String)->Unit={},
        val readback:()->Boolean
    ) {
        val logSuffix:String get()=if(phasePrefix.isEmpty()) "" else " scenario="+phasePrefix.removeSuffix("_")
    }
    internal class SplitRequest(val routing:AppRoutingSettings,val readback:()->Boolean)
    internal data class PublicPolicy(val alwaysOn:Boolean?,val lockdown:Boolean?)
    companion object {
        private const val PARK_IPV4="198.18.97.1"
        private const val PARK_IPV6="fd42:feed:9700::1"
        @Volatile internal var prestartPublicPolicy:PublicPolicy?=null
        @Volatile internal var request:Request?=null
        @Volatile internal var splitRequest:SplitRequest?=null
        @Volatile var instance:NativeProviderFixtureService?=null
        @Volatile var sourcePublished=false
        @Volatile var sourceRetired=false
        @Volatile var error:Throwable?=null
        @Volatile var stopError:Throwable?=null
        @Volatile var ready=CountDownLatch(1)
        @Volatile var parked=CountDownLatch(1)
    }
}

