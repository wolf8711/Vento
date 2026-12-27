# Xray Android 0.32 TEST — bounded authenticated LAN evidence

## Exact product
- Product commit `64dd67f3b0f9c602ee172c359e1cee4afb23c5d4`, tree `5c281fb6d58c519c14240244807c669e158058d5`, branch `experiment/xray-android-032-protected-lan-ingress`.
- [Exact build/runtime run 52177718176](https://github.com/wolf8711/Vento/actions/runs/52177718176), [runtime ZIP 18004510054](https://github.com/wolf8711/Vento/actions/runs/52177718176/artifacts/18004510054), ZIP SHA-256 `6282cd62f93e48f2adab520ba24dadc6ea3ba86cc3f740c75469cf2c34e70b67` downloaded and checked.
- APK `app-debug.apk` 73,994,064 bytes, SHA-256 `3f0dba07fb532775b94f50e8c3c3eba7fa12a24cee3d85a91cdfba7c7e7c9568`, versionName 0.32-test/versionCode 33, package org.vento.xraylab.safety. ARM64 and x86_64 native libraries in build evidence.
- Debug signer DN C=US, O=Android, CN=Android Debug, SHA-256 `bf5f41a7c9bb9525b9e90f7ebc694feab1321a5387338892b3358f61572237d1`. No release signing or continuity promise. Separate independent probe APK and signer.

## Exact artifact results
All referenced ZIP digests verified against GitHub metadata; APK log or SHA256SUMS matched the exact product APK above.
| Runtime | Artifact ID | Result |
|---|---:|---|
| Android 14 API34 native/app | 18002668129 | 21+38 checks, all PASS; actual WiFi/cellular AUTO HTTPS and side-by-side preservation |
| Android 10 API29 SystemUI tile | 18004455481 | 2 real cycles; forged blocked; no false HTTPS |
| Android 13 API33 SystemUI tile | 18002164078 | same |
| Android 16 API36 SystemUI tile | 18002878990 | same |
| Android 10 API29 widget host | 18001989543 | small/large, 2 real cycles; forged blocked; no false HTTPS |
| Android 13 API33 widget host | 18004000178 | same |
| Android 16 API36 widget host | 18003650601 | same |
| Android 13 API33 LAN | 18002667967 | complete real authenticated TCP proxy suite, 0 direct target attempts |
| Android 16 API36 LAN | 18003715606 | same |
| Android 10 API29 Google API LAN | 18002872323 | independent private source-bound connect timed out before auth |

## Android10 bounded diagnostic, exact APK unchanged
[QA-only source 95e0827b3e053efb6a604da360f774d9321f69fb](https://github.com/wolf8711/Vento/commit/95e0827b3e053efb6a604da360f774d9321f69fb), [run 52178602295](https://github.com/wolf8711/Vento/actions/runs/52178602295) downloads SHA-verified existing product APK, builds only independent QA probe/orchestration. No change to product TUN, route, listener, APK or embedded UI fixture.
- [AOSP/default API29 artifact18003248458](https://github.com/wolf8711/Vento/actions/runs/52178602295/artifacts/18003248458), ZIP SHA-256 `c00d38844de17a995eac5c79fca869381d905bfef362f860d58800260766397b`: verified exact APK, independent UID10117, private WiFi source/destination10.0.2.16. Explicit physical Network socket attempt fails SocketException, ordinary private-address-bound socket reaches listener. Seven negatives, two authenticated controlled TLS204 HTTP/SOCKS5 routes, three held-stream closures (explicit VPN stop, native-core death with Java TUN held, actual WiFi loss), old listener rejected, no auto-restart, rotated password, no credential in app diagnostic, five accepted fixture peer connections, direct physical target counter zero.
- [Google API29 artifact18002448631](https://github.com/wolf8711/Vento/actions/runs/52178602295/artifacts/18002448631), ZIP SHA-256 `5457afe124970f0d73624bb12c3b1718de1a17ac9a46e1e986a049d274358cc6`: verified exact APK; independent UID10147, explicit physical socket SocketException, private source/destination10.0.2.16, connect 2.5s timeout before no-auth exchange. `ss` repeatedly shows 10.0.2.16:43941 to selected private listener10.0.2.16:38365 SYN-SENT. Direct target counter zero, but no successful proxy ingress.
- Both images have wlan0 10.0.2.16/24, tun0 10.78.0.2/30, full default route via tun0, priority 0 local lookup including WLAN IP, priority12000 full VPN UID range 0-99999; root route-get local via lo. Expected dynamic network IDs differ. No exact cause of Google image local ingress discrepancy established; clean AOSP positive is actual API29 compatibility, **not all Android10 devices/Google image success**. Do not weaken allowBypass or full TUN to make emulator hairpin pass.

## Feature/safety boundary
LAN default OFF explicit user enable only; authenticated SOCKS5 TCP CONNECT and HTTP CONNECT; no UDP, no wildcard bind, no unauthenticated fallback, only selected private local address and same subnet. Ingress AF_INET accept-only listener/accepted same-subnet FD protected for local replies; no destination connect path from this descriptor. Every destination DNS/connect remains on exact verified own VPN Network with no direct fallback; only conservative safe single outbound configurations. Stop, native core death, interface loss close listener and both sides of held streams. Tests use actual UI, independent guest app and controlled external peer; **not a real second mobile phone/hotspot/LTE**, no public Internet target or paid provider. The source and APK remain a private experimental branch; unresolved first Android system-lockdown transition gap and stable release signing remain blockers. No claim of release or complete leak-free operation. No automatic LAN enabling or weakened routes for Android10.
