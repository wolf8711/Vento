# Performance and Android compatibility

## Supported platform range

The project declares Android 6.0 (API 23) and newer as its compatibility floor (minSdk = 23). This is not a claim that every feature has been device-tested on every Android release. Platform-specific VPN capabilities must be guarded by API checks and tested on representative OS versions.

## Memory policy

- Query ActivityManager.isLowRamDevice and use a simpler navigation transition on low-RAM devices.
- Do not use largeHeap; do not keep an Activity, View, Context, or screen in a process-wide singleton.
- Keep future server lists lazy; do not build large lists of composables eagerly.
- Run subscription parsing and engine work off the main thread.
- Bound caches and clear disposable UI caches on memory pressure.
- Persist only small UI state; reload server/profile data from the repository when needed.
- Keep VPN engine lifetime separate from Activity lifetime. The future VPN service must own native resources and release them on stop/revoke.

## UI smoothness policy

- Keep composables small and pass only the state each screen needs.
- Avoid parsing, sorting, disk/network access, and ping loops in composition.
- Use stable keys for future lazy server/profile lists.
- Animate navigation only on devices not classified as low-RAM; keep transitions short.
- Measure frame time and recomposition before adding micro-optimizations.

## Build optimization

Release builds enable R8 code shrinking and resource shrinking. Debug builds remain unminified for diagnostics.

## Verification still required

CI compilation does not measure runtime memory or frame pacing. Before calling the app optimized, profile cold start, tab navigation, and long-list scrolling on physical devices, including the Samsung SM-A325F (Android 13), a low-RAM device, and the oldest supported Android version available. Record PSS/Java heap, frame timing, startup time, and battery use before and after changes.
