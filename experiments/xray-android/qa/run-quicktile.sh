#!/usr/bin/env bash
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
LAB=/tmp/xray-lab
mkdir -p "$LAB/quicktile"
sha256sum "$LAB/app-debug.apk" > "$LAB/quicktile/apk.log"
adb install -r "$LAB/app-debug.apk"
# SystemUI is a real emulator, but shell lacks netlink permission.
# Root is only for independent route observation, never for a user device.
for attempt in 1 2 3; do
    adb root || true
    timeout 60 adb wait-for-device
    if [[ "$(adb shell id -u | tr -d '\r')" = 0 ]]; then break; fi
    sleep 2
done
test "$(adb shell id -u | tr -d '\r')" = 0
adb shell ip link show > "$LAB/quicktile/pre-test-interfaces.log"
adb logcat -c
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard
set +e
python3 experiments/xray-android/qa/test-quicktile-systemui.py "$LAB/quicktile" | tee "$LAB/quicktile/results.log"
rc=${PIPESTATUS[0]}
adb logcat -d > "$LAB/quicktile/android.log"
set -e
test "$rc" = 0
grep -Fx "XRAY_SYSTEMUI_TILE_PASS empty_opens=1 real_on_off=2 forged_start_stop_blocked=1 false_https=0" "$LAB/quicktile/results.log"
