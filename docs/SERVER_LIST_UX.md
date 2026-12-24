# Server list UX

Reference: Happ's official [ping guide](https://www.happ.su/main/ru/faq/ping) and [subscription management documentation](https://github.com/Flyfrog-LLC/Happ-docs/blob/main/dev-docs/app-management.md).

Vento adapts the interaction patterns, not the branding or implementation:
- Home opens and collapses subscription folders independently of the selected connection.
- A collapsed folder is a single header. It exposes count, active status, search, update, and direct TCP ping.
- The all-server screen is reachable directly from Home. It supports source filtering, source-local labels, search, protocol filtering, and provider/name/ping ordering.
- A profile may appear in multiple sources under different labels; it remains a single connection identity.
- Standalone imports have their own Home section and are included in the all-server screen.
- Tap a Home row to connect; tap its ping value separately to run the existing TCP check. No row swipe is introduced because Home uses horizontal navigation gestures.
- AUTO is one selectable row in provider order, never an expandable nested tab. Pressing it checks only that group's candidates. The explicit flat/search view can still inspect underlying endpoints. A separately published LTE node stays visible even if it is also a member of AUTO.

The change does not alter libbox configuration, connection logic, or probe implementation. JVM tests cover source labels, filtering, stable ordering, and restoring an expanded or explicitly collapsed folder. Device validation must still check touch targets, accessibility, scroll behavior with large subscriptions, and real connections before shipping.

Provider metadata is read using [Happ's documented label/description fields](https://github.com/Flyfrog-LLC/Happ-docs/blob/main/dev-docs/examples-of-links-and-parameters.md) and [subscription sort options](https://github.com/HappDev/happ_su/blob/main/dev-docs/app-management.md). NoName/Proxy placeholders are replaced only by real provider labels or the endpoint if none exists. The logical row order is saved separately from connection identity, including groups and mixed JSON/share-link documents. Explicit local sorting overrides provider defaults.

## Xray JSON document rows

The provider's Xray JSON array is a sequence of configurations, not a flat list of outbounds. [Happ's JSON handling](https://github.com/HappDev/happ_su/blob/main/dev-docs/examples-of-links-and-parameters.md) treats each document as a configuration; its `remarks` is the authoritative title and `meta.serverDescription` is a separate caption. Vento preserves each named document as one logical row in the original sequence. Automatic documents use their own candidate list, regular documents select their primary supported connection, and section-marker documents render as non-connectable headers. Internal and auxiliary outbounds are not shown as independent servers. This does not claim complete translation of arbitrary Xray multi-outbound routing into sing-box.

## Home scrolling

Combined mode uses one lazy list for the Home controls, subscription headers, provider rows and standalone profiles. Server counts do not override the setting. Separate mode retains the bounded subscription and server scroll areas. The row plan tests cover the 34-entry provider case, 1,000 entries, collapsed subscriptions, standalone rows and both modes. Actual touch/gesture behavior still needs device validation. The layout follows the [Android guidance for same-direction lists](https://developer.android.com/develop/ui/compose/lists#avoid-nesting-scrollable).

## Main AUTO and performance

The main AUTO searches only the currently expanded subscription's eligible logical candidates; an explicitly chosen provider AUTO row remains group-scoped. When subscriptions exist but are collapsed, the main button prompts the user to open one instead of searching other providers. Standalone profiles remain available to main AUTO if no subscriptions exist. The main coordinator ranks a bounded mixed TCP/UDP shortlist by fresh proxy URL tests where available, then accepts only a service-confirmed real VPN connection. Cached results and the last manual choice do not override a successful current test. The winning service identity and source are reflected on Home; existing provider order is unchanged. The UI pauses invisible animations, coalesces ping updates, reuses profile identities and loads application labels and diagnostic I/O off the main thread. Device speed and real network behavior still need validation.

## AUTO network selection

Main AUTO uses the actual selected physical upstream (Android Wi-Fi/cellular transport, not metered status or an enabled radio). Wi-Fi, Ethernet and other non-cellular upstreams search ordinary published entries; cellular searches provider-labeled LTE/mobile/whitelist entries. Provider section markers are interpreted in original order and never treated as servers. Generic AUTO groups do not leak an explicitly mobile-only member into Wi-Fi, and a shared profile retains the source appropriate to each network. If no eligible servers exist, AUTO reports that without silently starting another category. A manually chosen provider AUTO group remains scoped to its explicit group. LTE need not be Android-validated to qualify for selection, and a Wi-Fi hotspot is still Wi-Fi. An upstream category change during search invalidates the run; pressing AUTO again uses the new category. Existing VPN rollback is reported explicitly, never as an AUTO winner.

AUTO has no fixed candidate-count limit: every eligible unique connection from the opened subscription (or standalone-only collection) participates in ranking. The quick mode's current-network proxy shortlist is bounded, but the subsequent full-connection attempt order is not truncated to 32 entries. Search ends on a successful verified connection, cancellation, a network change, or the existing total time budget. A shared connection is not tested twice solely because two sources publish it.

## Compact subscription controls

Search, refresh, TCP ping and the overflow menu remain one-tap actions without four separate background tiles. The overflow contains rename, auto-refresh, diagnostics and delete. Provider-format comparison, manual format selection, physical-node display, HTTP GET and app storage are retained under Diagnostics, not the normal provider list. Selecting a format does not modify the subscription until Apply is pressed; closing the dialog keeps the existing mode. Auto-refresh interval choices are in a separate compact dialog. The physical diagnostic view has a visible return-to-provider-list action. The default logical ordering and both scrolling modes are unchanged.

## UI responsiveness and native stop handling

Home's visible content is disposed behind other full-screen pages while controller state and saveable scroll positions are retained. The profile store reuses parsed snapshots keyed by the exact persisted payload; migrated subscription-key lookups bypass the migration lock. Preference change bursts are coalesced, WorkManager setup and native log writes are taken off the UI critical path, and the native log ring retains its redaction and bounded size. Unexpected sing-box stop callbacks are generation/instance checked and native cleanup runs on the worker before a manual restart, probe failure, or reconnect is chosen. Explicit STOP has precedence. These code-path fixes require device testing for actual frame timing and reconnection behavior.

## Low-motion interface and measured performance

The main power button preserves the static ring and state colors without a continuous redraw or scale animation. Navigation, subscription expansion and ping indicators no longer require animation frame loops; progress counts remain visible. Long profile groups are lazily rendered, TCP probes skip UDP-only protocols, and Ping/Profiles publish result batches instead of per-server Main-thread updates. Native production logging defaults to warnings/errors; detailed logging is available in Diagnostics and applied on reconnect ([sing-box log levels](https://sing-box.sagernet.org/en/docs/configuration/log/)). The user-initiated 15-second frame sampler records only aggregate Android Window timings and the VPN state, not screenshots or traffic, with no background listener after completion. Its reports are retained separately in the diagnostic export. Actual frame metrics on the target device are not covered by JVM CI.

## Device performance measurement and optimized test builds

The installed debug build is not a representative Compose benchmark. Android recommends release/R8 and baseline-profile builds for performance measurements ([Compose performance guide](https://developer.android.com/develop/ui/compose/performance)). Signed CI builds therefore produce one ARM64 optimized release APK named with the CI run number, verified by apksigner and checked for the absence of the debuggable flag; unsigned fork builds retain a debug fallback. Changing build type does not publish or merge a release. Home's provider data, logical rows, classifications and metadata are prepared on a worker and retained across navigation; the default provider list reuses its prepared rows. Frame reports now include build type and approximate visible-screen aggregates to isolate further stalls. Re-measure on the actual Samsung without VPN and with VPN before drawing a performance conclusion.
