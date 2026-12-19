# Performance and Android compatibility

## Supported platform range

The app declares **minSdk = 24** (Android 7.0), **targetSdk = 35**, **compileSdk = 36**
(see `app/build.gradle.kts`). This is a build floor, not a claim that every feature
has been device-tested on every OS version. Guard platform VPN APIs with version
checks and verify on representative devices.

Release APK ABI split currently packages **arm64-v8a only** (device-focused release).
x86_64 / armeabi-v7a are out of scope for the default release artifact.

## Memory policy

- Query `ActivityManager.isLowRamDevice` and use simpler navigation transitions on low-RAM devices.
- Do not use `largeHeap`; do not keep Activity/View/Context in process-wide singletons.
- Keep server/profile lists lazy; do not build large composable trees eagerly.
- Run subscription parsing and engine work off the main thread.
- Bound caches; clear disposable UI caches on memory pressure.
- Persist only small UI state; reload profiles from stores when needed.
- VPN engine lifetime is owned by `VentoVpnService`, not by Activity.

## UI smoothness policy

- Keep composables small; pass only the state each screen needs.
- Avoid parsing, sorting, disk/network access, and ping loops in composition.
- Use stable keys for lazy lists.
- Animate navigation only on devices not classified as low-RAM; keep transitions short.
- Measure frame time and recomposition before micro-optimizations.

## Build optimization

Release builds enable R8 code shrinking and resource shrinking. ProGuard keep rules
cover `io.nekohasekai.libbox.**` and platform interface implementations used via
JNI/reflection. Debug builds remain unminified for diagnostics.

## Verification still required

CI compilation does not measure runtime memory or frame pacing. Before calling the
app optimized, profile cold start, tab navigation, and long-list scrolling on
physical devices, including the Samsung SM-A325F (Android 13), a low-RAM device,
and the oldest supported Android version available. Record PSS/Java heap, frame
timing, startup time, and battery use before and after changes.
