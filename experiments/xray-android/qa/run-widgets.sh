#!/usr/bin/env bash
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
LAB=/tmp/xray-lab
mkdir -p "$LAB/widgets"
sha256sum "$LAB/app-debug.apk" "$LAB/probe.apk" > "$LAB/widgets/apk.log"
adb install -r "$LAB/app-debug.apk"
adb install -r "$LAB/probe.apk"
for attempt in 1 2 3; do
    adb root || true
    timeout 60 adb wait-for-device
    if [[ "$(adb shell id -u | tr -d '\r')" = 0 ]]; then break; fi
    sleep 2
done
test "$(adb shell id -u | tr -d '\r')" = 0
# Bind permission only to the independently signed disposable QA host, not the product.
adb shell cmd appwidget grantbind --package com.vento.leakprobe --user 0
adb shell ip link show > "$LAB/widgets/pre-test-interfaces.log"
adb logcat -c
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard
set +e
python3 experiments/xray-android/qa/test-widget-host.py "$LAB/widgets" | tee "$LAB/widgets/results.log"
rc=${PIPESTATUS[0]}
adb logcat -d > "$LAB/widgets/android.log"
set -e
test "$rc" = 0
grep -Fx "XRAY_WIDGET_PASS small_large=2 real_on_off=2 no_profile_opens=1 forged_private_blocked=1 false_https=0" "$LAB/widgets/results.log"
