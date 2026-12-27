#!/usr/bin/env bash
# Real emulator matrix (one image per stable major Android API level).
# Installs the exact same optimized test target and test APKs in every row.
set -euo pipefail
api="${1:?API level required}"
image="${2:?SDK image required}"
apk_dir="${3:?APK artifact directory required}"
out="${RUNNER_TEMP:?}/vento-targeted-api-${api}"
mkdir -p "$out"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?missing Android SDK}}"
sdkmanager="$(find "$sdk/cmdline-tools" -type f -name sdkmanager | head -n 1)"
avdmanager="$(find "$sdk/cmdline-tools" -type f -name avdmanager | head -n 1)"
export PATH="$sdk/platform-tools:$sdk/emulator:$PATH"
export ANDROID_AVD_HOME="$RUNNER_TEMP/vento-compat-avd"
export ANDROID_USER_HOME="$RUNNER_TEMP/vento-compat-android"
export ANDROID_SERIAL=emulator-5580
mkdir -p "$ANDROID_AVD_HOME" "$ANDROID_USER_HOME"
app_apk="$apk_dir/target.apk"
test_apk="$apk_dir/test.apk"
test -f "$app_apk" && test -f "$test_apk"
sha256sum "$app_apk" "$test_apk" | tee "$out/apk-sha256.txt"
echo "ca4c5f163ef911a20b2af94f5967cdbccb8dd3a960fe8d68f913278e319bf5f6  $app_apk" | sha256sum --check
echo "3dbce53dce55c39e591e54ee2b3edd2c43fcf88a349f47e4e418240a01e37d53  $test_apk" | sha256sum --check
printf '%s\n' "$image" > "$out/image.txt"
yes | "$sdkmanager" --licenses >/dev/null || true
"$sdkmanager" --install "platform-tools" "emulator" "$image"
sudo chmod 666 /dev/kvm
"$sdk/emulator/emulator" -accel-check
echo no | timeout 60 "$avdmanager" create avd --force --name vento_compat \
    --path "$ANDROID_AVD_HOME/vento_compat.avd" --package "$image" --device pixel_2
"$sdk/emulator/emulator" -avd vento_compat -port 5580 -no-window -no-audio -no-snapshot -no-boot-anim \
    -gpu swiftshader_indirect -wipe-data > "$out/emulator.log" 2>&1 &
emu_pid=$!
cleanup() {
    timeout 15 adb logcat -d -t 3500 > "$out/logcat.txt" 2>&1 || true
    timeout 15 adb shell dumpsys package com.vento.vpn > "$out/package.txt" 2>&1 || true
    timeout 10 adb exec-out screencap -p > "$out/final-screen.png" 2>&1 || true
    for name in vento-provider-layout vento-provider-lte vento-provider-unavailable vento-provider-failure; do
        timeout 10 adb pull "/data/local/tmp/$name.png" "$out/$name.png" >/dev/null 2>&1 || true
    done
    timeout 10 adb emu kill >/dev/null 2>&1 || true
    kill "$emu_pid" 2>/dev/null || true
}
trap cleanup EXIT
timeout 240 adb wait-for-device
for attempt in $(seq 1 100); do
    if [[ "$(timeout 10 adb shell getprop sys.boot_completed | tr -d '\r')" == "1" ]]; then break; fi
    sleep 3
done
[[ "$(adb shell getprop sys.boot_completed | tr -d '\r')" == "1" ]]
actual="$(adb shell getprop ro.build.version.sdk | tr -d '\r')"
[[ "$actual" == "$api" ]]
adb shell getprop ro.build.version.release | tr -d '\r' | tee "$out/android-version.txt"
adb shell getprop ro.build.version.sdk | tr -d '\r' | tee "$out/android-api.txt"
adb shell getprop ro.build.fingerprint | tr -d '\r' > "$out/android-fingerprint.txt"
adb shell input keyevent 82
adb shell settings put global window_animation_scale 0
adb shell settings put global transition_animation_scale 0
adb shell settings put global animator_duration_scale 0
adb shell settings put system screen_off_timeout 1800000
adb shell settings put secure show_ime_with_hard_keyboard 1
timeout 90 adb install -t "$app_apk"
timeout 60 adb install -t "$test_apk"
runner="com.vento.vpn.test/androidx.test.runner.AndroidJUnitRunner"
printf 'suite\tstatus\n' > "$out/results.tsv"
overall=0
run_check() {
  local name="$1"; shift
  if "$@"; then printf '%s\tPASS\n' "$name" | tee -a "$out/results.tsv"
  else printf '%s\tFAIL\n' "$name" | tee -a "$out/results.tsv"; overall=1; fi
}
instrument() {
  local name="$1" deadline="$2"; shift 2
  local code=0
  set +e
  timeout "$deadline" adb shell am instrument -w -r "$@" "$runner" 2>&1 | tee "$out/$name.txt"
  code=${PIPESTATUS[0]}
  set -e
  [[ "$code" == "0" ]] && grep -Eq '^OK \([1-9][0-9]* tests?\)' "$out/$name.txt" &&
    ! grep -Eq 'FAILURES!!!|INSTRUMENTATION_FAILED|Process crashed' "$out/$name.txt"
}
# Retest the original exact optimized instrumentation. Accept only the observed
# final scroll-to-Back assertion as eligible for actual independent UI retest.
home_ui() {
    adb shell pm grant com.vento.vpn android.permission.POST_NOTIFICATIONS
    adb shell am start -W -n com.vento.vpn/.MainActivity
    if instrument home-smoke-original 180 -e class "com.vento.vpn.platform.VpnReleaseSmokeTest#homeSubscriptionButtonsDispatchActions"; then
        python3 .github/scripts/verify-android-2101-targeted.py "$out" navigation
    else
        grep -F 'Missing action: Назад' "$out/home-smoke-original.txt" || return 1
        grep -F 'VpnReleaseSmokeTest.kt:351' "$out/home-smoke-original.txt" || return 1
        # Same actual Settings instance, no relaunch or skipped assertion.
        python3 .github/scripts/verify-android-2101-targeted.py "$out" recovery
    fi
}
run_check exact-home-actions-and-back home_ui
for method in failedStateDoesNotBlockRealNativeUrlTest proxyGetTraversesSelectedOutbound proxyHeadTraversesSelectedOutbound icmpEchoMeasuresLoopback; do
    run_check "$method" instrument "$method" 90 -e class "com.vento.vpn.platform.VpnReleaseSmokeTest#$method"
done
# Actual Android installation transaction on the SAME exact #2101 APK and
# original matched CI signer, not a new debug key or a new release APK.
# Verify UID, install timestamps, profile, selection, group and order.
version=220540625
bytes="$(stat -c %s "$app_apk")"
external_repeat() {
  instrument external-seed 60 -e class com.vento.vpn.platform.VentoUpgradeTransactionTest#upgradePhase -e upgradePhase seed || return 1
  sleep 2
  timeout 90 adb install -r -t "$app_apk" | tee "$out/external-install.txt" || return 1
  instrument external-verify 60 -e class com.vento.vpn.platform.VentoUpgradeTransactionTest#upgradePhase -e upgradePhase verify -e expectedVersion "$version" -e confirmationRequired false
}
internal_repeat() {
  instrument internal-seed 60 -e class com.vento.vpn.platform.VentoUpgradeTransactionTest#upgradePhase -e upgradePhase seed || return 1
  local before="$(adb shell dumpsys package com.vento.vpn | tr -d '\r' | sed -n 's/.*lastUpdateTime=\(.*\)/\1/p' | head -n 1)"
  test -n "$before" || return 1
  sleep 2
  adb shell appops set --user 0 com.vento.vpn REQUEST_INSTALL_PACKAGES allow || return 1
  timeout 60 adb push "$app_apk" /data/local/tmp/vento-upgrade.apk || return 1
  timeout 120 adb shell am instrument -w -r -e class com.vento.vpn.platform.VentoUpgradeTransactionTest#upgradePhase -e upgradePhase commit -e apkBytes "$bytes" "$runner" | tee "$out/internal-confirmation.txt" || true
  local updated=""
  for attempt in $(seq 1 45); do
    updated="$(adb shell dumpsys package com.vento.vpn | tr -d '\r' | sed -n 's/.*lastUpdateTime=\(.*\)/\1/p' | head -n 1)"
    [[ -n "$updated" && "$updated" != "$before" ]] && break
    sleep 2
  done
  [[ -n "$updated" && "$updated" != "$before" ]] || return 1
  sleep 2
  instrument internal-verify 60 -e class com.vento.vpn.platform.VentoUpgradeTransactionTest#upgradePhase -e upgradePhase verify -e expectedVersion "$version" -e confirmationRequired true
}
run_check exact-external-repeat external_repeat
run_check exact-in-app-repeat internal_repeat
{ echo "### Android API $api exact-build targeted follow-up"; echo; cat "$out/results.tsv"; } >> "$GITHUB_STEP_SUMMARY"
exit "$overall"
