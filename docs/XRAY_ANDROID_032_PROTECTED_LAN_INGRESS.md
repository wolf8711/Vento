# Xray Android 0.32 TEST: protected local ingress

Private experimental product, not release or production APK. Preserve 0.31
lease, verification, safe configuration restrictions, local subnet checks,
authentication, DNS and exact VPN Network-bound egress, native state watcher,
bounded teardown, widgets and Quick Settings. 0.31 Java ServerSocket accepted
same-device independent WLAN clients on API33/36 but API29 ordinary private
source traffic reached SYN-SENT without listener accept. Secondary user
broadcast dispatch and later Google API emulator system crash did not establish
Android10 LAN support. Sing-box controlled API29 showed protected local raw
listener can accept local WLAN address from independent UID.

0.32 narrowly protects only the AF_INET accept-only listener, then each
accepted descriptor after verifying exact selected private local address,
same private subnet remote, and current lease. Listener and accepted descriptors
have no connect path. Use API21 Os.poll and bounded accept/read/write timeouts,
SO_REUSEADDR only (no reuseport); no hidden fcntl. Egress still uses the own
verified VPN Network socket factory + bindSocket, without protect or physical
fallback; DNS bound to the same lease. Upstream and local sockets closed on
route/core/interface loss. Test same ordinary app UID, private WiFi address,
controlled TLS, repeated explicit LAN start/stop, and direct physical target
counter zero on API29/33/36; also retain native, widget, tile regression.

This is guest-local independent UID, not physical second phone/hotspot/LTE.
No paid subscriptions, no actual public destination, no signing continuity
and no claim of completely leak-free first Android lockdown activation.
