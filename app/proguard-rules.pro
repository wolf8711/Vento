# libbox / sing-box Android binding — JNI + reflection (VentoLibboxRuntime / PlatformInterface)
-keep class io.nekohasekai.libbox.** { *; }
-keep interface io.nekohasekai.libbox.** { *; }
-keepclassmembers class io.nekohasekai.libbox.** { *; }

# Platform adapters implementing libbox interfaces
-keep class com.vento.vpn.platform.SingBoxEngine { *; }
-keep class com.vento.vpn.platform.SingBoxEngine$* { *; }
-keep class com.vento.vpn.platform.VentoLibboxRuntime { *; }
-keep class com.vento.vpn.platform.VentoLocalDnsTransport { *; }
-keep class com.vento.vpn.platform.VentoProbeSession { *; }
-keep class com.vento.vpn.platform.AndroidDefaultNetworkMonitor { *; }

# Keep ParcelFileDescriptor / VPN service entry points used from native side
-keep class com.vento.vpn.platform.VentoVpnService { *; }
