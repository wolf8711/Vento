"""Build only an isolated CI test APK with a fixture-owned HTTPS destination.
Do not install this APK on any user device or publish it as a product.
"""
from pathlib import Path
import subprocess
import shutil
import os

assert os.environ.get("GITHUB_ACTIONS") == "true"
here = Path(__file__).parent
probe = Path("app/src/main/java/com/vento/vpn/platform/FullRouteConnectivityCheck.kt")
assert subprocess.check_output(["git", "hash-object", str(probe)], text=True).strip() == "ec6bf1d5d556fd7bf87a8feb48e658794ea76c0f"
old = '''            "www.cloudflare.com" to "/cdn-cgi/trace",
            "www.google.com" to "/robots.txt",
            "example.com" to "/"'''
new = '''            "fixture.vento.invalid" to "/proof"'''
source = probe.read_text()
assert source.count(old) == 1
probe.write_text(source.replace(old, new))
# Deterministic isolated test synchronization immediately after real verified
# runtime acceptance, before publication. No status, TLS, or authority logic
# is replaced. The hook exists only in this disposable CI test build.
coordinator = Path("app/src/main/java/com/vento/vpn/platform/AutoConnectCoordinator.kt")
assert subprocess.check_output(["git", "hash-object", str(coordinator)], text=True).strip() == "608f70f61f303a04275ee9caa49efea7a6862137"
boundary = "                        winner = profile\n"
source = coordinator.read_text()
assert source.count(boundary) == 1
coordinator.write_text(source.replace(boundary, boundary + "                        AutoVerifiedRuntimeBoundary.onVerified?.invoke()\n"))
coordinator.with_name("AutoVerifiedRuntimeBoundary.kt").write_text("""
package com.vento.vpn.platform
object AutoVerifiedRuntimeBoundary {
    @Volatile var onVerified: (() -> Unit)? = null
}
""")
# Use the actual source refresh and the same presentation/scope builders as Home.
# Only the DNS origin for this isolated connectivity fixture is provided locally.
coordinator.with_name("NestedAutoRuntimeBridge.kt").write_text(r'''
package com.vento.vpn.platform
import android.content.Context
import com.vento.vpn.core.profile.*
object NestedAutoRuntimeBridge {
    fun importScope(context: Context, url: String): AutoCandidateScope {
        val prefs=context.getSharedPreferences("vento_subscriptions",Context.MODE_PRIVATE)
        val store=VpnProfileStore(context)
        val key=SubscriptionKey.stable(url)
        synchronized(SubscriptionMutationLock.lock) {
            check(prefs.edit().putStringSet("urls",prefs.getStringSet("urls",emptySet()).orEmpty()+url)
                .putString("client_mode_$key","@vento").commit())
        }
        check(com.vento.vpn.ui.refreshHomeSubscriptionResult(context,prefs,store,url).getOrThrow()==2)
        val ids=prefs.getStringSet("profiles_$key",emptySet()).orEmpty()
        check(ids.size==2)
        val profiles=profilesForSubscription(store.profiles(),ids,prefs.getString("profile_names_$key",null),null)
        val groups=SingBoxConfigImporter.decodeGroups(prefs.getString("groups_$key",null))
        val present=subscriptionListPresentation(profiles,groups,true).groups.single()
        check(present.group.name=="AUTO Nested Games" && present.group.type=="fallback:ordered")
        check(present.members.map{it.name}==listOf("Nested Rejected","Nested Working"))
        val scope=providerGroupAutoScope(url,present)
        check(scope.orderedFallback && scope.providerGroup!=null && scope.identities.toList()==present.group.memberTags)
        check(scope.candidates.values.all{it.sourceUrl==url})
        // Fixture-only DNS route for the isolated strict HTTPS target; the
        // fetched group, members, names, order and scope are not modified.
        check(prefs.edit().putString("runtime_policy_$key", """{"dns":{"servers":[{"type":"tcp","tag":"fixture-dns","server":"10.0.2.2","server_port":38053,"detour":"proxy"}],"final":"fixture-dns","strategy":"ipv4_only"}}""").commit())
        return scope
    }

    fun importDefault(context: Context, url: String): String {
        val prefs=context.getSharedPreferences("vento_subscriptions",Context.MODE_PRIVATE)
        val store=VpnProfileStore(context)
        val key=SubscriptionKey.stable(url)
        synchronized(SubscriptionMutationLock.lock) {
            check(prefs.edit().putStringSet("urls",prefs.getStringSet("urls",emptySet()).orEmpty()+url)
                .putString("client_mode_$key","@vento").commit())
        }
        check(com.vento.vpn.ui.refreshHomeSubscriptionResult(context,prefs,store,url).getOrThrow()==2)
        val ids=prefs.getStringSet("profiles_$key",emptySet()).orEmpty()
        check(ids.size==2)
        val profiles=profilesForSubscription(store.profiles(),ids,prefs.getString("profile_names_$key",null),null)
        val groups=SingBoxConfigImporter.decodeGroups(prefs.getString("groups_$key",null))
        val present=subscriptionListPresentation(profiles,groups,true).groups.single()
        check(present.group.name=="Manual Nested Default" && present.group.type=="selector")
        check(present.members.map{it.name}==listOf("Nested Alternative","Nested Working"))
        check(present.isManualSelector)
        check(!present.group.isAutomatic() && !present.group.isUnavailable())
        val primary=checkNotNull(present.primaryMember())
        check(primary.name=="Nested Working" && present.group.defaultTag==primary.identity)
        // Isolated fixture: display only this source so the real Home row is reachable.
        check(prefs.edit().putStringSet("urls",setOf(url))
            .putString("home_expanded_subscription",url)
            .putString("home_last_selected_subscription",url)
            .putBoolean("home_all_subscriptions_collapsed",false)
            .putString("runtime_policy_$key", """{"dns":{"servers":[{"type":"tcp","tag":"fixture-dns","server":"10.0.2.2","server_port":38053,"detour":"proxy"}],"final":"fixture-dns","strategy":"ipv4_only"}}""").commit())
        return primary.identity
    }

    fun shrinkDefault(context: Context, url: String): String {
        val prefs=context.getSharedPreferences("vento_subscriptions",Context.MODE_PRIVATE)
        val store=VpnProfileStore(context)
        val key=SubscriptionKey.stable(url)
        check(com.vento.vpn.ui.refreshHomeSubscriptionResult(context,prefs,store,url).getOrThrow()==1)
        val ids=prefs.getStringSet("profiles_$key",emptySet()).orEmpty()
        check(ids.size==1)
        val profiles=profilesForSubscription(store.profiles(),ids,prefs.getString("profile_names_$key",null),null)
        val groups=SingBoxConfigImporter.decodeGroups(prefs.getString("groups_$key",null))
        val present=subscriptionListPresentation(profiles,groups,true,
            manualChoices=ManualSelectorChoices.decode(prefs.all["manual_selector_choices_$key"]),manualSourceIds=ids).groups.single()
        check(present.isManualSelector && present.manualChoice==ManualSelectorChoices.Decision.Pending)
        check(present.members.single().name=="Nested Working" && present.primaryMember()==null)
        check(store.selected()==null && store.currentManualBinding()!=null)
        check(prefs.edit().putString("runtime_policy_$key", """{"dns":{"servers":[{"type":"tcp","tag":"fixture-dns","server":"10.0.2.2","server_port":38053,"detour":"proxy"}],"final":"fixture-dns","strategy":"ipv4_only"}}""").commit())
        return ids.single()
    }
}
''')
shutil.copyfile(here / "AutoVerifiedRuntimeFixtureTest.kt",
    Path("app/src/androidTest/java/com/vento/vpn/platform/AutoVerifiedRuntimeFixtureTest.kt"))
with Path("app/proguard-runtime-smoke.pro").open("a") as out:
    out.write("""
-keep class com.vento.vpn.platform.NestedAutoRuntimeBridge { *; }
-keep class com.vento.vpn.platform.AutoConnectCoordinator** { *; }
-keep class com.vento.vpn.platform.AutoVerifiedRuntimeBoundary { *; }
-keep class com.vento.vpn.platform.AutoRunRegistry** { *; }
-keep class com.vento.vpn.platform.AutoRunRegistryKt { *; }
-keep class com.vento.vpn.platform.SubscriptionMutationLock { *; }
-keep class com.vento.vpn.platform.AndroidDefaultNetworkMonitor { *; }
-keep class com.vento.vpn.core.profile.AutoUpstream { *; }
-keep class com.vento.vpn.core.profile.AutoCandidate** { *; }
-keep class com.vento.vpn.core.profile.ProviderAutoGroupTarget** { *; }
-keep class com.vento.vpn.core.profile.SingBoxConfigImporter** { *; }
-keep class com.vento.vpn.core.diagnostics.DiagnosticsStore { *; }
""")


