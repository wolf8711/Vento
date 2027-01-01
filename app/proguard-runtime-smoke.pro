# The test runner loads this shared AndroidX class during instrumentation onCreate.
# Applied only to CI's x86_64 target APK; the shipped ARM64 rules remain unchanged.
-keep class androidx.tracing.** { *; }

# AndroidJUnitRunner also uses shared Kotlin stdlib entry points outside app reachability.
-keep class kotlin.** { *; }

# Instrumentation calls these target-app APIs directly. AGP applies the target's
# name mapping to test bytecode but cannot resurrect removed/rewritten methods.
# Keep the cross-APK boundary intact; all rules here are x86_64 smoke-only.
-keep class com.vento.vpn.platform.VentoApkInstaller { *; }
-keep class com.vento.vpn.platform.VentoProbeSession { *; }
-keep class com.vento.vpn.platform.VentoProbeSession$* { *; }
-keep class com.vento.vpn.platform.SubscriptionKey { *; }
-keep class com.vento.vpn.core.diagnostics.DiagnosticsStore { *; }
-keep class com.vento.vpn.core.profile.VpnProfileStore { *; }
-keep interface com.vento.vpn.core.profile.VpnProfile { *; }
-keep class com.vento.vpn.core.profile.SimpleProxyProfile { *; }

-keep class com.vento.vpn.platform.SubscriptionRequestIdentity { *; }

# Real provider parser and serialized publication metadata are called directly
# from the separate release instrumentation APK.
-keep class com.vento.vpn.core.profile.SubscriptionImportPipeline { *; }
-keep class com.vento.vpn.core.profile.VpnSubscriptionParser$ParsedSubscription { *; }
-keep class com.vento.vpn.core.profile.SingBoxConfigImporter { *; }
-keep class com.vento.vpn.core.profile.SingBoxConfigImporter$Group { *; }

# The lifecycle fixture directly reads/writes app routing in the optimized target.
-keep class com.vento.vpn.core.routing.AppRoutingStore { *; }
-keep class com.vento.vpn.core.routing.AppRoutingSettings { *; }
-keep enum com.vento.vpn.core.routing.AppRoutingMode { *; }

# Fragment preference instrumentation reads the actual production option before
# probing TLS. These two types are only kept in CI's optimized smoke target.
-keep class com.vento.vpn.platform.TunnelPreferencesKt { *; }
-keep class com.vento.vpn.core.protocol.TunnelOptions { *; }

# Lifecycle instrumentation waits for the actual service instance to finish destruction.
# Retain the companion getter and pre-dispatch failure guard invoked directly
# across the separate optimized test APK boundary.
-keep class com.vento.vpn.platform.VentoVpnService$Companion {
    public boolean getServiceLive*(...);
    public boolean recordUnstartedCommandFailure*(android.content.Context,java.lang.String);
}

# Actual failed AUTO candidate + rollback exercised through the production coordinator.
# The separate instrumentation APK calls these entry points, not a mock coordinator.
-keep class com.vento.vpn.platform.AutoConnectCoordinator$Companion { *; }
-keep enum com.vento.vpn.platform.AutoConnectMode { *; }
-keep class com.vento.vpn.core.profile.AutoCandidateScope { *; }
-keep class com.vento.vpn.core.profile.AutoCandidateChoice { *; }

# Direct scan instrumentation invokes the production lane and socket batch across
# the optimized target APK boundary. Preserve only these CI entry points.
-keep class com.vento.vpn.platform.DirectScanGateKt { *; }
-keep class com.vento.vpn.platform.DirectScanGate { *; }
-keep class com.vento.vpn.platform.DirectScanGate$* { *; }
-keep class com.vento.vpn.platform.DirectPingBatch { *; }
-keep class com.vento.vpn.platform.DirectPingBatch$* { *; }
-keep class com.vento.vpn.platform.DirectPingEndpoint { *; }

# Exact optimized runtime smoke invokes native ICMP admission across the
# separate instrumentation APK boundary. Preserve only this smoke API/result.
-keep class com.vento.vpn.platform.PhysicalIcmpEcho { *; }
-keep class com.vento.vpn.platform.PhysicalIcmpEcho$* { *; }
