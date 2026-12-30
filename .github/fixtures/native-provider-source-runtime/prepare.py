"""Isolated test APK ONLY; never change product manifest or signed release."""
import re
from pathlib import Path
import shutil
root=Path("app/src/main")
here=Path(__file__).parent
platform=root/"java/com/vento/vpn/platform"
# The instrumentation APK is compiled separately from the optimized target APK.
# Put WorkManager calls in a fixture-only target-side bridge, so R8 can optimize
# WorkManager normally without breaking an external Kotlin Companion reference.
(platform/"ScheduledWarningFixtureBridge.kt").write_text("""package com.vento.vpn.platform
import android.content.Context
import android.os.SystemClock
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import java.util.concurrent.TimeUnit
object ScheduledWarningFixtureBridge {
    fun hasActivePeriodic(context: Context): Boolean = WorkManager.getInstance(context)
        .getWorkInfosForUniqueWork(SubscriptionWarningScheduler.WORK).get(10, TimeUnit.SECONDS)
        .any { !it.state.isFinished }
    fun awaitPeriodicCancellation(context: Context): Boolean {
        val deadline = SystemClock.elapsedRealtime() + 10_000
        while (hasActivePeriodic(context) && SystemClock.elapsedRealtime() < deadline) Thread.sleep(100)
        return !hasActivePeriodic(context)
    }
    fun runWorker(context: Context): Boolean {
        val manager = WorkManager.getInstance(context)
        val work = OneTimeWorkRequestBuilder<SubscriptionWarningWorker>().build()
        manager.enqueue(work).result.get(10, TimeUnit.SECONDS)
        val deadline = SystemClock.elapsedRealtime() + 20_000
        var state = manager.getWorkInfoById(work.id).get(5, TimeUnit.SECONDS)?.state
        while (state?.isFinished != true && SystemClock.elapsedRealtime() < deadline) {
            Thread.sleep(100)
            state = manager.getWorkInfoById(work.id).get(5, TimeUnit.SECONDS)?.state
        }
        return state == WorkInfo.State.SUCCEEDED
    }
}
""")
shutil.copyfile(here/"NativeProviderFixtureService.kt",platform/"NativeProviderFixtureService.kt")
shutil.copyfile(here/"NativeProviderRuntimeFixtureTest.kt",Path("app/src/androidTest/java/com/vento/vpn/platform/NativeProviderRuntimeFixtureTest.kt"))
shutil.copyfile(here/"ProviderMetadataRuntimeFixtureTest.kt",Path("app/src/androidTest/java/com/vento/vpn/platform/ProviderMetadataRuntimeFixtureTest.kt"))
shutil.copyfile(here/"AutoScanDnsRuntimeFixtureTest.kt",Path("app/src/androidTest/java/com/vento/vpn/platform/AutoScanDnsRuntimeFixtureTest.kt"))
p=root/"AndroidManifest.xml"
s=p.read_text()
s,n=re.subn(r'<service\s+android:name="\.platform\.VentoVpnService"[^>]*>.*?</service>',"",s,flags=re.S)
assert n==1
assert s.count("</application>")==1
s=s.replace("</application>",'''<activity android:name=".platform.NativeProviderFixtureConsentActivity" android:exported="false" />
    <service android:name=".platform.NativeProviderFixtureService" android:exported="false"
    android:permission="android.permission.BIND_VPN_SERVICE" android:foregroundServiceType="specialUse">
    <intent-filter><action android:name="android.net.VpnService" /></intent-filter>
    <property android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE" android:value="Isolated TUN instrumentation fixture" />
    </service>
</application>''')
assert s.count('android:name="android.net.VpnService"')==1
p.write_text(s)
p=Path("app/proguard-runtime-smoke.pro")
with p.open("a") as f:f.write("""
-keep class com.vento.vpn.platform.NativeProviderFixtureConsentActivity { *; }
-keep class com.vento.vpn.platform.NativeProviderFixtureService** { *; }
-keep class com.vento.vpn.platform.NativeProviderSourceSnapshot** { *; }
-keep class com.vento.vpn.platform.NativeProviderCatalogPlan** { *; }
-keep class com.vento.vpn.platform.NativeProviderStartupGuard** { *; }
-keep class com.vento.vpn.platform.NativeGroupTerminalWitness** { *; }
-keep class com.vento.vpn.platform.SingBoxEngine$StagedGroupProbe { *; }
-keep class com.vento.vpn.platform.SubscriptionMutationLock { *; }
-keep class com.vento.vpn.core.profile.VpnSubscriptionParser { *; }
-keep class com.vento.vpn.core.profile.VlessSubscriptionClient { *; }
-keep class com.vento.vpn.core.profile.SubscriptionFetchResult { *; }
# Headers are constructed by the separate release instrumentation APK.
-keep class okhttp3.Headers { *; }
-keep class okhttp3.Headers$Builder { *; }
-keep class okhttp3.OkHttpClient { *; }
-keep class okhttp3.OkHttpClient$Builder { *; }
-keep class okhttp3.Request { *; }
-keep class okhttp3.Request$Builder { *; }
-keep interface okhttp3.Call { *; }
-keep class okhttp3.Response { *; }
-keep class okhttp3.ResponseBody { *; }
-keep class com.vento.vpn.platform.SubscriptionMetadataPersistenceKt { *; }
-keep class com.vento.vpn.ui.SubscriptionAlertNotifier { *; }
-keep class com.vento.vpn.ui.SubscriptionWarningPolicy** { *; }
-keep class com.vento.vpn.platform.SubscriptionWarningScheduler** { *; }
-keep class com.vento.vpn.platform.SubscriptionWarningWorker { *; }
-keep class com.vento.vpn.platform.ScheduledWarningFixtureBridge { *; }
-keep class com.vento.vpn.platform.SubscriptionRefreshPermit** { *; }
-keep class com.vento.vpn.platform.SubscriptionNetworkBinding** { *; }
-keep class com.vento.vpn.core.profile.SubscriptionHttpBinding** { *; }
-keep class com.vento.vpn.platform.AutoScanDnsBatch** { *; }
-keep interface com.vento.vpn.platform.AutoScanDnsRequest { *; }
-keep class com.vento.vpn.platform.Api29AutoDns** { *; }
-keep class com.vento.vpn.platform.AndroidAutoScanDnsKt { *; }
-keep class com.vento.vpn.core.protocol.TunnelOptions { *; }
""")

