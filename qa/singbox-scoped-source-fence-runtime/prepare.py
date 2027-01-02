"""Apply only inside separately checked-out Android fixture, not product branch."""
from pathlib import Path
import re,shutil,sys
fixture=Path(__file__).parent
root=Path(sys.argv[1]); main=root/"app/src/main"; platform=main/"java/com/vento/vpn/platform"
engine=platform/"SingBoxEngine.kt"
s=engine.read_text()
anchor="    private fun stagedLockdownCurrent(): Boolean ="
assert s.count(anchor)==1
engine.write_text(s.replace(anchor,(fixture/"engine-method.kt").read_text()+anchor))
shutil.copyfile(fixture/"ScopedBindingFixtureService.kt",platform/"ScopedBindingFixtureService.kt")
target=root/"app/src/androidTest/java/com/vento/vpn/platform"
target.mkdir(parents=True,exist_ok=True)
shutil.copyfile(fixture/"ScopedBindingRuntimeFixtureTest.kt",target/"ScopedBindingRuntimeFixtureTest.kt")
p=main/"AndroidManifest.xml";s=p.read_text()
assert s.count("</queries>")==1
s=s.replace("</queries>",'<package android:name="com.vento.fixture.admin" /></queries>')
s,n=re.subn(r'<service\s+android:name="\.platform\.VentoVpnService"[^>]*>.*?</service>',"",s,flags=re.S)
assert n==1
assert s.count("</application>")==1
s=s.replace("</application>",'''<activity android:name=".platform.ScopedBindingConsentActivity" android:exported="false" />
    <service android:name=".platform.ScopedBindingFixtureService" android:exported="false"
    android:permission="android.permission.BIND_VPN_SERVICE" android:foregroundServiceType="specialUse">
    <intent-filter><action android:name="android.net.VpnService" /></intent-filter>
    <property android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE" android:value="Isolated TUN scope QA" />
    </service>
</application>''')
assert s.count('android:name="android.net.VpnService"')==1
p.write_text(s)
with (root/"app/proguard-runtime-smoke.pro").open("a") as f:
    f.write("""
-keep class com.vento.vpn.platform.ScopedBindingConsentActivity { *; }
-keep class com.vento.vpn.platform.ScopedBindingFixtureService** { *; }
-keep class com.vento.vpn.platform.NativeProviderSourceSnapshot** { *; }
-keep class com.vento.vpn.platform.NativeProviderSourceSnapshotStore** { *; }
-keep class com.vento.vpn.platform.NativeProviderCatalogPlan** { *; }
-keep class com.vento.vpn.platform.NativeProviderStartupGuard** { *; }
-keep class com.vento.vpn.platform.SubscriptionMutationLock { *; }
-keep class com.vento.vpn.core.profile.VpnSubscriptionParser { *; }
-keep class com.vento.vpn.core.profile.VpnProfileStore { *; }
-keep class com.vento.vpn.core.profile.SingBoxConfigImporter** { *; }
-keep class com.vento.vpn.core.protocol.TunnelOptions { *; }
""")

# QA-only source mutation hooks in the isolated checkout. No production files
# in the branch itself are edited. Test real invalidation and profile writes.
shutil.copyfile(fixture/"NativeProviderFixtureMutationFence.kt",platform/"NativeProviderFixtureMutationFence.kt")
p=platform/"SubscriptionAutoRefresh.kt";s=p.read_text()
anchor='        val key = "refresh_generation_${SubscriptionKey.key(prefs, url)}"'
assert s.count(anchor)==1
p.write_text(s.replace(anchor,'        NativeProviderFixtureMutationFence.beforeSourceMutation(url)\n'+anchor))
p=main/"java/com/vento/vpn/core/profile/VpnProfileStore.kt";s=p.read_text()
anchor='        check(prefs.edit().putString("profiles", encoded).commit()) {'
assert s.count(anchor)==1
p.write_text(s.replace(anchor,'        com.vento.vpn.platform.NativeProviderFixtureMutationFence.beforeProfilesPersist(rawLinks(prefs.getString("profiles", "").orEmpty()),links)\n'+anchor))
with (root/"app/proguard-runtime-smoke.pro").open("a") as f:
    f.write("-keep class com.vento.vpn.platform.NativeProviderFixtureMutationFence** { *; }\n")
