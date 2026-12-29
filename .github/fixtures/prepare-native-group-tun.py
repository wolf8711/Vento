"""Stage the isolated service into this CI checkout, never into product artifacts."""
from pathlib import Path
import shutil
root=Path("app/src/main")
platform=root/"java/com/vento/vpn/platform"
shutil.copyfile(".github/fixtures/NativeGroupTunService.kt",platform/"NativeGroupTunService.kt")
shutil.copyfile(".github/fixtures/NativeGroupTunFixtureTest.kt",Path("app/src/androidTest/java/com/vento/vpn/platform/NativeGroupTunFixtureTest.kt"))
p=platform/"SingBoxEngine.kt"
s=p.read_text()
needle="    /** Capture only a generated full-route configuration"
assert s.count(needle)==1
# Same production openTun, protect, network identification and native flow witness.
s=s.replace(needle,'''    @Synchronized
    internal fun startNativeGroupFixture(input: NativeProviderGroupPlan.Plan): NativeGroupDiagnostics {
        val plan = NativeProviderGroupPlan.fixtureHealthPlan(input)
        val config = plan.config
        check(!started && VpnService.prepare(vpnService)==null)
        stopping=false
        upstreamProtectFailed.set(false)
        setupLibbox()
        val server=CommandServer(VentoCommandServerHandler(), VentoPlatformInterface())
        try {
            stagedGroupActive=true
            server.start()
            commandServer=server
            activeConfig=config
            server.startOrReloadService(config, OverrideOptions())
            started=true
            return attachGroupDiagnostics(plan)
        } catch(error: Exception) {
            closeGroupDiagnostics()
            started=false
            commandServer=null
            activeConfig=null
            stagedGroupActive=false
            runCatching { server.close() }
            runCatching { server.closeService() }
            AndroidDefaultNetworkMonitor.stop(vpnService)
            closeTun()
            throw error
        }
    }

    internal fun fixtureNoGroupAuthority(): Boolean {
        val network = currentVpnProbeNetwork() ?: return false
        return stagedGroupActive && captureLanSharingConfig() == null &&
            capturePinnedVpnTransport(network) { true } == null
    }

    internal fun fixtureWitness(source: InetAddress, port: Int, target: InetAddress, targetPort: Int) =
        vpnFlowWitnesses.expect(source,port,target,targetPort)

'''+needle)
p.write_text(s)
# Preserve private sealed-plan identity and immutable member policies. Only
# the fixture build can construct a plan with the isolated health endpoint.
p=platform/"NativeProviderGroupPlan.kt"
s=p.read_text()
needle="    fun create("
assert s.count(needle)==1
s=s.replace(needle,'''    internal fun fixtureHealthPlan(input: Plan): Plan {
        require(input is GeneratedPlan && input.source == "fixture" && input.groupTag == "AUTO")
        val root = JSONObject(input.config)
        val group = root.getJSONArray("outbounds").getJSONObject(0)
        require(group.optString("tag") == "proxy" && group.optString("type") == "urltest")
        group.put("url", "http://10.0.2.2:38090/health").put("interval", "2s")
        if (input.mode == Mode.FASTEST) group.put("tolerance", 1)
        return GeneratedPlan(input.source, input.groupTag, input.mode, input.membersByTag,
            root.toString(), input.memberPolicies.toList())
    }

'''+needle)
p.write_text(s)
p=root/"AndroidManifest.xml"
s=p.read_text();assert s.count("</application>")==1
s=s.replace("</application>",'''<activity android:name=".platform.NativeGroupConsentActivity" android:exported="false" />
        <service android:name=".platform.NativeGroupTunService" android:exported="false"
            android:permission="android.permission.BIND_VPN_SERVICE" android:foregroundServiceType="specialUse">
            <intent-filter><action android:name="android.net.VpnService" /></intent-filter>
            <property android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE" android:value="Isolated TUN instrumentation fixture" />
        </service>
    </application>''')
p.write_text(s)
p=Path("app/proguard-runtime-smoke.pro")
with p.open("a") as f:f.write("\n-keep class com.vento.vpn.platform.NativeGroupConsentActivity { *; }\n-keep class com.vento.vpn.platform.NativeGroupTunService { *; }\n-keep class com.vento.vpn.platform.NativeGroupTunService$* { *; }\n-keep class com.vento.vpn.platform.VpnFlowWitnesses$Ticket { *; }\n-keep class com.vento.vpn.platform.NativeGroupFixtureTelemetry { *; }\n-keep class com.vento.vpn.platform.NativeGroupFixtureTelemetry$* { *; }\n")

# Preserve the Kotlin diagnostic witness types for the separate instrumentation APK.
with p.open("a") as f:
    f.write("\n-keep class com.vento.vpn.platform.NativeGroupTerminalWitness { *; }\n-keep class com.vento.vpn.platform.NativeGroupTerminalWitness$* { *; }\n")

