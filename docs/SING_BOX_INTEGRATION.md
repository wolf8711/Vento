# sing-box integration plan

## Decision

Use the official Android `libbox` binding as Vento's packet-processing engine. Vento remains the native Kotlin/Jetpack Compose application responsible for profiles, subscriptions, server lists, ping UI, settings, and diagnostics.

Pinned initial dependency: `com.github.singbox-android:libbox:1.14.7`.

## Important architecture boundary

sing-box must own the complete data plane and the TUN file descriptor. The Android service must implement the libbox `PlatformInterface` contract and return the descriptor created by Android `VpnService.Builder.establish()` from `openTun()`. Do not run the old packet pump, custom TCP bridge, DNS relay, or a second TUN alongside sing-box.

Vento's existing `VlessProfile` remains the subscription/UI model. A dedicated converter will produce a validated sing-box JSON configuration from the selected profile. Raw subscription links and UUIDs must never be written to diagnostics.

## Migration stages

1. **Dependency and build verification** — add the pinned libbox AAR dependency and JitPack repository; confirm GitHub Actions resolves the artifact and builds the APK.
2. **Profile-to-config conversion** — map VLESS server, port, UUID, transport, TLS/Reality, SNI, fingerprint, public key, short ID, ALPN, and flow into sing-box JSON. Reject combinations that cannot be represented; do not silently discard parameters.
3. **Config validation** — use the libbox validation API available in the pinned binding before starting the service. Surface exact validation errors in diagnostics without exposing credentials.
4. **Android platform adapter** — implement the required libbox `PlatformInterface` methods, especially protected socket handling, TUN establishment, network interface enumeration, and lifecycle callbacks. Keep the existing default route disabled until the engine passes controlled tests.
5. **Service lifecycle** — start/stop/reload a `CommandServer` from `VentoVpnService`; sing-box owns packet processing. Do not mix the legacy manual TCP/DNS relay with the new engine.
6. **Device verification** — verify VLESS TCP, TLS, Reality/Vision where configured, DNS, HTTPS, bidirectional traffic, stop/restart, and Android 13 behavior. Only then enable the full route.
7. **Retire legacy prototype** — remove the custom VLESS socket, TCP bridge, DNS relay, and test-TUN implementation after parity and regression tests pass.

## Safety gates

- No full-device route until DNS, TCP handshake, bidirectional data, HTTPS, and clean shutdown pass on a physical Android device.
- A successful ping is only endpoint reachability; it is not proof of VPN forwarding.
- The service must not report Connected merely because Android granted VPN permission or a TUN descriptor was created.
- On config, core, or TUN failure, close resources and leave normal device routing intact.

## Compatibility and licensing

The initial dependency is pinned so a future upstream update cannot silently change the binding API. libbox 1.14.7 declares Android API 24 as its minimum. Vento's `minSdk` is therefore set to 24 (Android 7.0); Android 6.0 / API 23 is not supported by this engine version. Verify ABI packaging in CI before promising support for additional device architectures.

The libbox Android wrapper is GPL-3.0. Before distributing Vento with this linked engine, review and satisfy the applicable GPL source, notice, and license obligations for the combined application. Keep upstream license and copyright notices with the project.

## Current implementation status

Only stage 1 is started by the Gradle dependency/repository change. No sing-box service is started yet; the existing custom test-TUN path is not replaced until the adapter and lifecycle are implemented and tested.
