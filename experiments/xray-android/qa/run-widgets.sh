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
# The independently signed host requests real user consent via ACTION_APPWIDGET_BIND.
# Start the empty VPN app once to clear Android's package-stopped state.
adb shell am start -n org.vento.xraylab.safety/org.vento.xraylab.TestActivity
sleep 2
adb shell dumpsys appwidget > "$LAB/widgets/initial-providers.log"
adb shell ip link show > "$LAB/widgets/pre-test-interfaces.log"
adb logcat -c
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard
set +e
python3 experiments/xray-android/qa/test-widget-host.py "$LAB/widgets" | tee "$LAB/widgets/results.log"
rc=${PIPESTATUS[0]}
adb logcat -d > "$LAB/widgets/android.log"
adb shell dumpsys appwidget > "$LAB/widgets/final-widgets.log" || true
set -e
test "$rc" = 0
grep -Fx "XRAY_WIDGET_PASS small_large=2 real_on_off=2 no_profile_opens=1 forged_private_blocked=1 false_https=0" "$LAB/widgets/results.log"
test "$(grep -c 'VentoWidget: WIDGET_START_ROUTED' "$LAB/widgets/android.log")" = 2
test "$(grep -c 'VentoWidget: WIDGET_STOP_ACCEPTED' "$LAB/widgets/android.log")" = 2
! grep -Eq 'VentoWidget: WIDGET_(TICKET_REJECTED|STOP_STALE|LOCKED)' "$LAB/widgets/android.log"
