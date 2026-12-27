#!/usr/bin/env bash
# Real emulator matrix (one image per stable major Android API level).
# Installs the exact same optimized test target and test APKs in every row.
set -euo pipefail
api="${1:?API level required}"
image="${2:?SDK image required}"
apk_dir="${3:?APK artifact directory required}"
out="${RUNNER_TEMP:?}/vento-method-batch-api-${api}"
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
adb shell input keyevent 224
adb shell wm dismiss-keyguard || true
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
run_suite() {
  local name="$1" deadline="$2"; shift 2
  local code=0
  set +e
  timeout "$deadline" adb shell am instrument -w -r "$@" "$runner" 2>&1 | tee "$out/$name.txt"
  code=${PIPESTATUS[0]}
  set -e
  if [[ "$code" == "0" ]] && grep -Eq '^OK \([1-9][0-9]* tests?\)' "$out/$name.txt" && ! grep -Eq 'FAILURES!!!|INSTRUMENTATION_FAILED|Process crashed' "$out/$name.txt"; then
      printf '%s\tPASS\n' "$name" | tee -a "$out/results.tsv"
  else
      printf '%s\tFAIL\n' "$name" | tee -a "$out/results.tsv"
      timeout 10 adb exec-out screencap -p > "$out/$name-failure.png" 2>/dev/null || true
      timeout 10 adb shell uiautomator dump /data/local/tmp/vento-qa-failure.xml >/dev/null 2>&1 || true
      timeout 10 adb pull /data/local/tmp/vento-qa-failure.xml "$out/$name-failure.xml" >/dev/null 2>&1 || true
      overall=1
  fi
}

# Run the three new tests independently, preserving exact optimized target/test bytes.
run_suite method-native 150 -e class 'com.vento.vpn.platform.VpnReleaseSmokeTest#proxyMethodsBatchThroughDistinctNativePeers'
run_suite method-cancel 120 -e class 'com.vento.vpn.platform.VpnReleaseSmokeTest#methodBatchCancellationAndNativeTakeoverCloseEverySocket'
run_suite method-home 120 -e class 'com.vento.vpn.platform.VpnReleaseSmokeTest#homeProxyListUsesParallelTlsAndDoesNotPersistFalseSuccess'
timeout 20 adb logcat -d -s VentoFixture:I VentoProbe:I > "$out/method-markers.txt" || true
# The tests already assert actual peer delivery, method, 204/403/dead results and
# closure. Preserve timing/concurrency evidence separately from suite status.
for marker in 'METHOD_BATCH verb=GET peers=3 dead=1 ok=2' 'METHOD_BATCH verb=HEAD peers=3 dead=1 ok=2' 'METHOD_CANCEL takeover=false' 'METHOD_CANCEL takeover=true' 'METHOD_HOME_TLS_PARALLEL=true no_false_success=true'; do
    if ! grep -F "$marker" "$out/method-markers.txt"; then
        echo "Missing native evidence: $marker" | tee -a "$out/results.tsv"
        overall=1
    fi
done
{ echo "### Android API $api"; echo; cat "$out/results.tsv"; } >> "$GITHUB_STEP_SUMMARY"
exit "$overall"
