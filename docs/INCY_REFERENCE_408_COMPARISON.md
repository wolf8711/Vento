# Comparison against user-provided INCY 4.0.8 — 2026-12-27

Scope: read-only APK package/manifest, declared native ABIs and UI resources; not source copying or execution. Incy.apk SHA-256 c49f3d1ea70750d6201f9a6f54ae465353d2eb4b3d7672d74360fc119ec37b19; build 408, target 36, min 24, ARM64/ARMv7. Vento comparison baseline #2102 (sing-box), Xray Android 0.25 experimental, Windows 0.34 and SwitchLab. The reference app has not been run: current Linux host is x86_64 with no adb, emulator or KVM; it cannot measure reference performance. Do not equate manifest/resource evidence with functionality or security proof.

| Capability | INCY package evidence | Vento and next acceptance gate |
|---|---|---|
| Manual connect, TUN and proxy-only | Declared VPN and proxy-only services | Android manual TUN starts before HTTPS proof; Xray experiment; Windows system proxy+TUN. Compare click-to-TUN and verified HTTPS on same network before performance claims. |
| Parallel ping | Four dedicated FerrumPingService declarations | #2102 four concurrent isolated GET/HEAD in one core; native local tests; serial native URLTest remains distinct. No copying of closed implementation. |
| Quick settings / widgets | One tile service, two widgets | This branch adds native tile and reuses central UI, exact current action, permission and unlock path; runtime test still required. Widgets later; accurate state/no unsolicited connect. |
| Provider groups / metadata | Labels for provider-managed order and updates | #2102 generalized fixtures preserve original logical rows; test additional provider-independent document graphs, no real provider parity claim. |
| Split routing / DNS / IP / MTU | Routing menus and DNS settings resources | Existing Vento partial implementations; test routing and leak matrix including UDP/TCP/IPv6 and failures. |
| VPN sharing | Resources for authenticated HTTP/SOCKS5 hotspot access | Missing validated Vento sharing feature; own-network opt-in, credentials, bind only requested LAN, no physical fallback, verified on independent second client. |
| Backup / statistics / boot / reconnect | Resource labels and boot receiver | Verify existing Vento capabilities individually; add explicit user-controlled backup and restore, session stats, boot and reconnect with consent. |
| ARMv7 and Android target 36 | Native ARMv7 and ARM64, target 36 | Current signed Vento APK ARM64 target 35; do not claim all CPU families or Android releases. Check future target SDK changes before shipping. |

Windows remains a single EXE; native WFP/Kill Switch and app routing must not ship before Windows runtime safety validation. Separate Xray APK is not a production replacement. No new paid subscription requests, provider impersonation, or external upload of the reference APK.
