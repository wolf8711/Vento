"""Ephemeral CI only: plug the exact persisted product plan into the proven
test transport. Never publish this injected engine or fixture trust anchor."""
from pathlib import Path
import re
p=Path("app/src/main/java/com/vento/vpn/platform")
t=Path("app/src/androidTest/java/com/vento/vpn/platform/NativeGroupTunFixtureTest.kt")
def once(s,old,new):
    assert s.count(old)==1,old
    return s.replace(old,new)
# All source and terminal proof rules come from the pinned product blob.
# In this fixture ONLY, pin a single numeric loopback emulator host certificate.
f=p/"NativeProviderCatalogPlan.kt"
s=f.read_text()
s=once(s,"    fun create(",'''    internal fun fixtureTrustPlan(input: Plan, pem: String): Plan {
        require(input is GeneratedPlan && input.groupTag == "AUTO")
        val root = JSONObject(input.config)
        val out = root.getJSONArray("outbounds")
        val group = out.getJSONObject(0)
        require(group.getString("tag") == "proxy" && group.getString("type") == "urltest")
        require(group.getString("mode") == "failover" &&
            group.getString("url") == "https://10.0.2.2:38090/health" &&
            group.getString("interval") == "2s")
        require(out.length() == 4 && (1..2).all {
            out.getJSONObject(it).getString("type") == "socks" &&
                out.getJSONObject(it).getString("server") == "10.0.2.2" &&
                out.getJSONObject(it).getInt("server_port") == 38080+it
        })
        require(!root.has("certificate"))
        require(pem.startsWith("-----BEGIN CERTIFICATE-----") &&
            pem.trimEnd().endsWith("-----END CERTIFICATE-----"))
        root.put("certificate",JSONObject().put("store","none").put("certificate",JSONArray().put(pem)))
        val stripped=JSONObject(root.toString()).apply { remove("certificate") }.toString()
        check(stripped == input.config) { "Fixture changed provider config" }
        return GeneratedPlan(input.groupTag,input.membersByTag,root.toString(),input.memberPolicies)
    }

    fun create(''')
f.write_text(s)
for file in ["SingBoxEngine.kt","NativeGroupDiagnostics.kt","NativeGroupTunService.kt"]:
    f=p/file;s=f.read_text().replace("NativeProviderGroupPlan.","NativeProviderCatalogPlan.")
    if file=="SingBoxEngine.kt":
        s=once(s,"input: NativeProviderCatalogPlan.Plan): NativeGroupDiagnostics {\n        val plan = NativeProviderCatalogPlan.fixtureHealthPlan(input)",
            "input: NativeProviderCatalogPlan.Plan, pem: String): NativeGroupDiagnostics {\n        val plan = NativeProviderCatalogPlan.fixtureTrustPlan(input,pem)")
    if file=="NativeGroupTunService.kt":
        s=once(s,"telemetry=engine!!.startNativeGroupFixture(plan)",'''check(fixtureSnapshot?.matches(fixtureRecapture?.invoke())==true)
                Log.i("NativeGroupTun","PRODUCT_SOURCE_STAGE worker_revalidated=true")
                telemetry=engine!!.startNativeGroupFixture(plan,checkNotNull(fixturePem))''')
        start=s.index("        // Construct the routing settings inside the optimized app")
        end=s.index("        internal fun reset(",start)
        s=s[:start]+s[end:]
        # Staged test contains no production path or arbitrary plan via Intent.
        s=once(s,'''        internal fun reset(plan:NativeProviderCatalogPlan.Plan){''','''        @Volatile private var fixtureSnapshot:NativeProviderSourceSnapshot.Staged?=null
        @Volatile private var fixtureRecapture:(()->NativeProviderSourceSnapshot.Staged?)?=null
        @Volatile private var fixturePem:String?=null
        internal fun reset(snapshot:NativeProviderSourceSnapshot.Staged, pem:String,
                           recapture:()->NativeProviderSourceSnapshot.Staged?){
            check(snapshot.matches(recapture()))
            fixtureSnapshot=snapshot;fixtureRecapture=recapture;fixturePem=pem
            val plan=snapshot.plan''')
    f.write_text(s)
# The separate QA run calls one test only. Remove unused legacy fixture
# methods from this generated test copy, not product or earlier QA branches.
s=t.read_text()
start=s.index("    private fun exercise(")
end=s.index("    /** Independent process",start)
s=s[:start]+s[end:]
start=s.index("    @Test fun independentFailover()")
end=s.index("    private fun policy(",start)
s=s[:start]+s[end:]
start=s.index("    @Test fun fastest()")
s=s[:start]+"}\n"
s=s.replace("import com.vento.vpn.core.profile.SimpleProxyProfile",'''import android.content.Context
import com.vento.vpn.core.profile.SimpleProxyProfile
import com.vento.vpn.core.profile.SingBoxConfigImporter
import com.vento.vpn.core.profile.SUBSCRIPTION_PRESENTATION_SCHEMA
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.profile.VpnSubscriptionParser
import com.vento.vpn.core.routing.AppRoutingSettings
import com.vento.vpn.core.protocol.TunnelOptions
import org.json.JSONObject''')
s=once(s,'''        val members=listOf(38081,38082).map{NativeProviderGroupPlan.Member(SimpleProxyProfile("socks","10.0.2.2",it,"peer-$it"),"fixture",null)}
        NativeGroupTunService.reset(NativeProviderGroupPlan.create("fixture","AUTO",NativeProviderGroupPlan.Mode.FAILOVER,members))''','''        installSourcePlan()''')
helper='''    private fun installSourcePlan() {
        val args=InstrumentationRegistry.getArguments()
        check(args.getString("catalogFixture")=="isolated-disposable")
        val raw="""{"outbounds":[
          {"type":"urltest","tag":"AUTO","outbounds":["peer-38081","peer-38082"],"mode":"failover","url":"https://10.0.2.2:38090/health","interval":"2s"},
          {"type":"socks","tag":"peer-38081","server":"10.0.2.2","server_port":38081},
          {"type":"socks","tag":"peer-38082","server":"10.0.2.2","server_port":38082}
        ]}"""
        val parsed=VpnSubscriptionParser.parseDetailed(raw)
        val other=VpnSubscriptionParser.parseDetailed(raw.replace(
            "\\"peer-38081\\",\\"peer-38082\\"","\\"peer-38082\\",\\"peer-38081\\""))
        val row=parsed.groups.single()
        val source="https://first.example/test"
        val previous="https://second.example/test"
        val prefs=app.getSharedPreferences("vento_subscriptions",Context.MODE_PRIVATE)
        val store=VpnProfileStore(app)
        synchronized(SubscriptionMutationLock.lock) {
            check(prefs.getStringSet("urls",emptySet()).orEmpty().isEmpty())
            check(store.saveAllAndGetProfiles(parsed.entries).size==2)
            val ids=parsed.entries.map{it.second.identity}.toSet()
            check(ids.size==2 && ids==other.entries.map{it.second.identity}.toSet())
            val editor=prefs.edit().putStringSet("urls",setOf(source,previous))
                .putString("home_last_selected_subscription",previous)
            for ((url,groups) in listOf(source to parsed.groups,previous to other.groups)) {
                val k=SubscriptionKey.stable(url)
                editor.putBoolean("subscription_key_migrated_$k",true)
                    .putInt("presentation_schema_$k",SUBSCRIPTION_PRESENTATION_SCHEMA)
                    .putStringSet("profiles_$k",ids)
                    .putString("groups_$k",SingBoxConfigImporter.encodeGroups(groups))
                    .putString("runtime_policy_$k","")
                    .putLong("updated_$k",100L)
                    .putLong("refresh_generation_$k",1L)
            }
            check(editor.commit())
            store.select(parsed.entries.last().second)
        }
        val capture=NativeProviderSourceSnapshotStore(app)
        fun current()=capture.capture(source,row,AppRoutingSettings(),TunnelOptions())
        val initial=checkNotNull(current())
        val wrong=checkNotNull(capture.capture(previous,other.groups.single(),AppRoutingSettings(),TunnelOptions()))
        check(!initial.matches(wrong))
        check(initial.plan.membersByTag.values.toList()==row.memberTags)
        val out=JSONObject(initial.plan.config).getJSONArray("outbounds")
        check(out.getJSONObject(1).getInt("server_port")==38081 && out.getJSONObject(2).getInt("server_port")==38082)
        check(JSONObject(initial.plan.config).getJSONArray("outbounds").getJSONObject(0).getString("url")=="https://10.0.2.2:38090/health")
        val der=checkNotNull(args.getString("fixtureCert"))
        val pem="-----BEGIN CERTIFICATE-----\\n"+der.chunked(64).joinToString("\\n")+"\\n-----END CERTIFICATE-----\\n"
        NativeGroupTunService.reset(initial,pem,::current)
        Log.i("NativeGroupTun","PRODUCT_SOURCE_STAGE persisted=true exact_order=true other_rejected=true exact_health=true")
    }

'''
s=once(s,"    private fun policy(",helper+"    private fun policy(")
# The truthful profile identity is from the exact parsed plan, not peer label.
# The independent fixture checks port ordering above and leaf labels/terminal
# tags here. Keep identity comparison (SimpleProxyProfile identity uses endpoint).
t.write_text(s)

with Path("app/proguard-runtime-smoke.pro").open("a") as f:
    f.write("""
-keep class com.vento.vpn.platform.NativeProviderSourceSnapshot** { *; }
-keep class com.vento.vpn.platform.NativeProviderCatalogPlan** { *; }
-keep class com.vento.vpn.platform.SubscriptionMutationLock { *; }
-keep class com.vento.vpn.core.profile.VpnSubscriptionParser { *; }
-keep class com.vento.vpn.core.protocol.TunnelOptions { *; }
-keep class com.vento.vpn.core.routing.AppRoutingSettings { *; }
""")
