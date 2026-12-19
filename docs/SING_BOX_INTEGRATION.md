# sing-box / libbox integration status

## Runtime decision

Vento uses the Android libbox binding as its production packet-processing engine. The app remains responsible for UI, profiles, subscriptions, settings, diagnostics and Android VPN lifecycle. libbox owns packet processing and the TUN data plane.

The binding currently packaged by the project is the local AAR:

`app/libs/libbox-1.14.7-lx.48.aar`

Do not describe this as the generic Maven artifact `com.github.singbox-android:libbox:1.14.7`: the checked-in dependency is the `1.14.7-lx.48` build. Verify the exact source, ABI contents, API compatibility and license notices before replacing or redistributing it.

## Implemented runtime path

The production connection path is:

1. `VentoVpnService` receives the connect request, selects the active `VpnProfile`, waits for an available physical network and prepares the Android foreground service.
2. `SingBoxEngine` builds the profile-specific sing-box JSON and initializes libbox through `VentoLibboxRuntime.ensure()`.
3. `SingBoxEngine` creates and starts a libbox `CommandServer`, then calls `startOrReloadService(config, OverrideOptions())`.
4. The Android `PlatformInterface` implementation supplies platform callbacks. In particular, `openTun()` uses `VpnService.Builder`, calls `establish()`, retains the `ParcelFileDescriptor`, and returns its file descriptor to libbox.
5. Outbound sockets are excluded from the VPN with `VpnService.protect()`. Failure is recorded and checked by the service before accepting the connection.
6. Physical interfaces are reported from Android `ConnectivityManager` / `LinkProperties`; network changes are monitored and forwarded to libbox with `resetNetwork()`.
7. Shutdown closes the libbox service before releasing the retained TUN descriptor.

The production service starts `SingBoxEngine`. The legacy `TunPacketPump` helper remains in the repository, but it is not the packet-processing engine started by the production service. Do not start a second TUN or a parallel hand-written TCP/DNS packet bridge.

### Important distinction: converter defaults vs production routing

`VlessSingBoxConfig.create()` and `ProtocolSingBoxConfig.create()` expose a `fullRoute` parameter whose default is `false`; that default is useful for limited configuration/probe callers and must not be interpreted as the production VPN route. The production `VentoVpnService` explicitly calls the engine with `fullRoute = true` for both VLESS and the other supported profiles. The production acceptance check therefore runs after the full IPv4/IPv6 default-route TUN has been installed. Do not change this call or the VLESS routing path as part of documentation or cleanup work.

VLESS can retry supported WebSocket Host modes when the imported profile has no explicit Host header. This is a bounded compatibility fallback within the same full-route acceptance flow, not a separate DNS-only production tunnel.

## Profile conversion

Profile-to-config conversion is implemented in:

- `VlessSingBoxConfig` — VLESS, including TCP, WebSocket, gRPC, HTTPUpgrade and XHTTP transports, TLS/Reality, Vision flow and supported XHTTP extra fields.
- `ProtocolSingBoxConfig` — VMess, Trojan, Shadowsocks, Hysteria, Hysteria2, TUIC and WireGuard, including AmneziaWG options represented by the profile model.

A converter is not a blanket compatibility guarantee. Unsupported or invalid combinations must fail explicitly; each protocol, transport and server-specific option still requires real connection tests. Runtime policy options may also report warnings when a requested setting is not implemented by the adapter/core.

## Connection acceptance and routing gate

The service waits for a physical upstream before starting the engine. For the selected profile it starts the full-route TUN and then runs `FullRouteConnectivityCheck` through that route (DNS, TCP, TLS and HTTPS). VLESS may try the supported WebSocket Host variants. The app publishes **Connected** only when the end-to-end check succeeds and the upstream socket protection check passes.

Important: the full route is installed as part of engine startup **before** the acceptance probe completes. This is not a preflight test performed while the device remains entirely outside the VPN. If the check fails, the service stops the engine and reports failure; it must not leave the UI in Connected state. Preserve this fail-closed behavior and do not weaken the acceptance checks.

A successful endpoint ping alone is not evidence that TUN forwarding works. The acceptance check must exercise real traffic through the active VPN.

## Implementation status by stage

| Stage | Status | Notes |
|---|---|---|
| Pin and package libbox | Implemented | Local `1.14.7-lx.48` AAR is included and used by the app. |
| Profile-to-config conversion | Implemented in code | VLESS and the listed protocol converters exist; compatibility is still per-profile/per-option. |
| Config validation | Runtime-start validation only | The service submits JSON to libbox at startup and handles startup errors. A separate pre-start validation pass is not currently established by this code path. |
| Android platform adapter | Implemented in code | Includes TUN establishment, protect(), physical interface enumeration and network monitoring. |
| Service lifecycle | Implemented in code | Production `VentoVpnService` starts/stops `SingBoxEngine`; libbox owns packet processing. |
| Device verification | Ongoing / per-protocol | CI build and unit tests do not prove every protocol or Android version. Verify real DNS, bidirectional traffic, HTTPS, stop/restart and network handover on physical devices. |
| Remove legacy prototype | Not complete | Legacy helper/source files remain; confirm no production references before deleting them. |

## Safety and diagnostics requirements

- Do not publish **Connected** merely because VPN permission was granted, a CommandServer started, or a TUN descriptor was created.
- Keep the end-to-end DNS/TCP/TLS/HTTPS acceptance check and upstream socket protection check.
- On config, core, TUN or connectivity failure, close libbox and the TUN descriptor, report a useful error and avoid a false Connected state.
- Never write raw subscription links, UUIDs, passwords, private keys, tokens, Reality keys or sensitive XHTTP values to diagnostics.
- Treat ping as reachability only, not as proof of full VPN forwarding.
- Do not change the working VLESS engine path as part of documentation updates.

## Android and licensing

The app declares `minSdk = 24` (Android 7.0), `targetSdk = 35` and `compileSdk = 36`. The release ABI split currently packages only `arm64-v8a`; it is intentionally not a universal/multi-ABI APK. The configured default version name is `0.1.3`, unless overridden by the release environment. These are build settings, not proof of physical compatibility across every Android version or device. Keep the compatibility matrix based on actual device tests.

The bundled libbox distribution is GPL-3.0 according to the project’s current dependency notes. Before distributing builds, verify the exact license and source corresponding to the `1.14.7-lx.48` AAR and include all required source, license and copyright notices for the distributed combination.
