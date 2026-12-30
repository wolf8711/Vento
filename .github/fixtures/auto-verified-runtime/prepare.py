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
assert subprocess.check_output(["git", "hash-object", str(coordinator)], text=True).strip() == "74077fbbe63ec3ddd09fe51d4d128358e5986f48"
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
shutil.copyfile(here / "AutoVerifiedRuntimeFixtureTest.kt",
    Path("app/src/androidTest/java/com/vento/vpn/platform/AutoVerifiedRuntimeFixtureTest.kt"))
with Path("app/proguard-runtime-smoke.pro").open("a") as out:
    out.write("""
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

