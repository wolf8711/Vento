#!/usr/bin/env bash
# Real replacements on a disposable Android 13 AOSP emulator. No user device is touched.
set -euo pipefail

root="$(pwd)"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?missing Android SDK}}"
tools="$sdk/build-tools/$ANDROID_BUILD_TOOLS"
sdkmanager="$(find "$sdk/cmdline-tools" -type f -name sdkmanager | head -n 1)"
avdmanager="$(find "$sdk/cmdline-tools" -type f -name avdmanager | head -n 1)"
baseline_sha="a3b79f82a9fda78c0c7d973797615ebb22d74fe2"
baseline="$RUNNER_TEMP/vento-upgrade-baseline"
out="$RUNNER_TEMP/vento-upgrade-results"
mkdir -p "$out"

one_apk() {
  local dir="$1"
  local -a found
  mapfile -t found < <(find "$dir" -type f -name '*.apk' -print | sort)
  if [[ "${#found[@]}" -ne 1 ]]; then
    echo "Expected exactly one APK in $dir, found ${#found[@]}" >&2
    return 1
  fi
  printf '%s\n' "${found[0]}"
}
new_apk="$(one_apk "$root/app/build/outputs/apk/release")"
test_apk="$(one_apk "$root/app/build/outputs/apk/androidTest/release")"

# Compile the actual prior #2053 source for the CI emulator ABI, with the same
# local test signing key. The distributed ARM64 APK separately verifies the
# persistent production signing fingerprint.
git fetch --depth=1 origin "$baseline_sha"
git worktree add --detach "$baseline" "$baseline_sha"
mkdir -p "$baseline/app/libs"
cp "$root/app/libs/libbox-1.14.7-lx.48.aar" "$baseline/app/libs/"
GITHUB_RUN_NUMBER=2053 VENTO_RUNTIME_SMOKE=true gradle -p "$baseline" --no-daemon :app:assembleRelease
old_apk="$(one_apk "$baseline/app/build/outputs/apk/release")"

version_code() {
  "$tools/aapt" dump badging "$1" | sed -n "s/^package:.* versionCode='\([^']*\)'.*/\1/p"
}
old_code="$(version_code "$old_apk")"
new_code="$(version_code "$new_apk")"
[[ "$old_code" == "1003" && "$new_code" =~ ^[0-9]+$ && "$new_code" -gt "$old_code" ]]
echo "Testing Android package replacement $old_code -> $new_code" | tee "$out/versions.txt"
"$tools/apksigner" verify --print-certs "$old_apk" > "$out/old-cert.txt"
"$tools/apksigner" verify --print-certs "$new_apk" > "$out/new-cert.txt"
diff <(grep -F 'Signer #1 certificate SHA-256 digest:' "$out/old-cert.txt") \
     <(grep -F 'Signer #1 certificate SHA-256 digest:' "$out/new-cert.txt")

"$sdkmanager" --install "system-images;android-33;default;x86_64"
# Gradle's managed emulator changes the Android home discovery environment.
# Explicitly share one AVD directory between avdmanager and emulator.
export ANDROID_AVD_HOME="$RUNNER_TEMP/vento-upgrade-avd"
export ANDROID_USER_HOME="$RUNNER_TEMP/vento-upgrade-android"
mkdir -p "$ANDROID_AVD_HOME" "$ANDROID_USER_HOME"
echo no | timeout 60 "$avdmanager" create avd --force --name vento_upgrade_api33 \
    --path "$ANDROID_AVD_HOME/vento_upgrade_api33.avd" --package "system-images;android-33;default;x86_64" --device pixel_2
echo "Created AVDs in $ANDROID_AVD_HOME"
ls -la "$ANDROID_AVD_HOME"
test -f "$ANDROID_AVD_HOME/vento_upgrade_api33.ini"
"$sdk/emulator/emulator" -list-avds | grep -Fx vento_upgrade_api33
export ANDROID_SERIAL=emulator-5580
"$sdk/emulator/emulator" -avd vento_upgrade_api33 -port 5580 -no-window -no-audio -no-snapshot -no-boot-anim \
    -gpu swiftshader_indirect -wipe-data > "$out/emulator.log" 2>&1 &
emu_pid=$!
cleanup() {
  timeout 10 adb shell 'pkill -INT screenrecord' >/dev/null 2>&1 || true
  timeout 20 adb pull /data/local/tmp/vento-walkthrough.mp4 "$out/vento-walkthrough.mp4" >/dev/null 2>&1 || true
  # Keep the actual screen even if a visual assertion fails.
  timeout 10 adb pull /data/local/tmp/vento-provider-layout.png "$out/provider-layout.png" >/dev/null 2>&1 || true
  timeout 10 adb pull /data/local/tmp/vento-provider-auto.png "$out/provider-auto.png" >/dev/null 2>&1 || true
  timeout 10 adb pull /data/local/tmp/vento-provider-before-scroll.png "$out/provider-before-scroll.png" >/dev/null 2>&1 || true
  for frame in $(seq 0 7); do
    timeout 10 adb pull "/data/local/tmp/vento-provider-auto-frame-$frame.png" "$out/provider-auto-frame-$frame.png" >/dev/null 2>&1 || true
  done
  timeout 10 adb pull /data/local/tmp/vento-provider-lte.png "$out/provider-lte.png" >/dev/null 2>&1 || true
  timeout 10 adb pull /data/local/tmp/vento-provider-unavailable.png "$out/provider-unavailable.png" >/dev/null 2>&1 || true
  timeout 10 adb pull /data/local/tmp/vento-provider-failure.png "$out/provider-failure.png" >/dev/null 2>&1 || true
  timeout 10 adb logcat -d -t 2000 > "$out/logcat.txt" 2>&1 || true
  timeout 10 adb shell dumpsys package com.vento.vpn > "$out/package.txt" 2>&1 || true
  timeout 10 adb emu kill >/dev/null 2>&1 || true
  kill "$emu_pid" >/dev/null 2>&1 || true
}
trap cleanup EXIT
echo "Waiting for upgrade emulator"
timeout 180 adb wait-for-device || { cat "$out/emulator.log"; exit 1; }
boot_deadline=$((SECONDS + 240))
while (( SECONDS < boot_deadline )); do
  [[ "$(timeout 10 adb shell getprop sys.boot_completed | tr -d '\r')" == "1" ]] && break
  kill -0 "$emu_pid" || { cat "$out/emulator.log"; exit 1; }
  sleep 2
done
[[ "$(timeout 10 adb shell getprop sys.boot_completed | tr -d '\r')" == "1" ]]
echo "Upgrade emulator booted"
adb shell wm dismiss-keyguard
adb shell settings put global window_animation_scale 0
adb shell settings put global transition_animation_scale 0
adb shell settings put global animator_duration_scale 0

runner="com.vento.vpn.test/androidx.test.runner.AndroidJUnitRunner"
test_class="com.vento.vpn.platform.VentoUpgradeTransactionTest#upgradePhase"
bytes="$(stat -c %s "$new_apk")"
phase() {
  local label="$1" phase_name="$2"; shift 2
  timeout 120 adb shell am instrument -w -e class "$test_class" -e upgradePhase "$phase_name" "$@" "$runner" \
      | tee "$out/$label.txt"
  grep -F 'OK (1 test)' "$out/$label.txt"
}
read_installed_code() {
  timeout 10 adb shell dumpsys package com.vento.vpn | tr -d '\r' | sed -n 's/.*versionCode=\([0-9]*\).*/\1/p' | head -n 1
}
read_installed_update_time() {
  adb shell dumpsys package com.vento.vpn | tr -d '\r' | sed -n 's/.*lastUpdateTime=\(.*\)/\1/p' | head -n 1
}
install_baseline() {
  echo "Installing verified prior fixture $old_code"
  timeout 90 adb install -t "$old_apk"
  timeout 60 adb install -r -t "$test_apk"
  [[ "$(read_installed_code)" == "$old_code" ]]
}
system_upgrade() {
  local label="$1" before updated
  before="$(read_installed_update_time)"
  [[ -n "$before" ]]
  # PackageManager dumps timestamps to seconds, so guarantee a distinct value.
  sleep 2
  adb shell appops set --user 0 com.vento.vpn REQUEST_INSTALL_PACKAGES allow
  echo "Starting system installer transaction $label"
  timeout 60 adb push "$new_apk" /data/local/tmp/vento-upgrade.apk
  # The old process may be killed during the click. Its instrumentation exit
  # is not proof of success; the fresh process must verify the transaction.
  timeout 120 adb shell am instrument -w -e class "$test_class" -e upgradePhase commit \
      -e apkBytes "$bytes" "$runner" | tee "$out/$label-confirmation.txt" || true
  for attempt in $(seq 1 45); do
    updated="$(read_installed_update_time)"
    [[ "$(read_installed_code)" == "$new_code" && -n "$updated" && "$updated" != "$before" ]] && break
    sleep 2
  done
  [[ "$(read_installed_code)" == "$new_code" && "$(read_installed_update_time)" != "$before" ]]
  sleep 3
  phase "$label-verify" verify -e expectedVersion "$new_code" -e confirmationRequired true
}

# Standard Android install-over: real previous package, actual data and UID retained.
install_baseline
phase external-seed seed
timeout 90 adb install -r -t "$new_apk" | tee "$out/external-install.txt"
[[ "$(read_installed_code)" == "$new_code" ]]
phase external-verify verify -e expectedVersion "$new_code" -e confirmationRequired false

# Fresh fixture for the second path ONLY (not a workaround on the user's phone).
adb uninstall com.vento.vpn
install_baseline
phase in-app-seed seed
system_upgrade in-app-previous-build

# Also exercise the updated installer itself, including its real UI/confirmation.
phase current-seed seed
system_upgrade in-app-current-build
echo "PASS: real upgrade over #2053, real in-app PackageInstaller confirmation, UID and subscription data preserved; no reboot during either upgrade." | tee "$out/PASS.txt"

# Record actual Android pixels while the instrumented user journey runs.
timeout 95 adb shell screenrecord --size 720x1280 --bit-rate 2000000 --time-limit 80 \
    /data/local/tmp/vento-walkthrough.mp4 > "$out/screenrecord.txt" 2>&1 &
recorder=$!
sleep 1
phase provider-layout walkthrough
# The instrumentation checks exact unique logical titles in the hierarchy. OCR
# independently checks both original captions and row order on actual pixels,
# avoiding stale UiAutomator accessibility bounds for the second line.
for frame in $(seq 0 7); do
  timeout 15 adb pull "/data/local/tmp/vento-provider-auto-frame-$frame.png" "$out/provider-auto-frame-$frame.png"
done
if ! command -v tesseract >/dev/null || ! tesseract --list-langs 2>/dev/null | grep -Fxq eng; then
  sudo apt-get update -qq
  sudo apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-eng
fi
ocr_dir="$RUNNER_TEMP/vento-provider-ocr-data"
mkdir -p "$ocr_dir"
eng_data="$(find /usr/share/tesseract-ocr -name eng.traineddata -type f | head -n 1)"
test -f "$eng_data"
cp "$eng_data" "$ocr_dir/eng.traineddata"
curl --fail --location --retry 3 'https://raw.githubusercontent.com/tesseract-ocr/tessdata_fast/87416418657359cb625c412a48b6e1d6d41c29bd/rus.traineddata' -o "$ocr_dir/rus.traineddata"
echo "e16e5e036cce1d9ec2b00063cf8b54472625b9e14d893a169e2b0dedeb4df225  $ocr_dir/rus.traineddata" | sha256sum --check
python3 "$root/.github/scripts/verify-provider-auto-pixels.py" "$out" "$ocr_dir"
timeout 10 adb shell 'pkill -INT screenrecord' || true
wait "$recorder" || true
timeout 25 adb pull /data/local/tmp/vento-walkthrough.mp4 "$out/vento-walkthrough.mp4"
test -s "$out/vento-walkthrough.mp4"
timeout 15 adb pull /data/local/tmp/vento-provider-layout.png "$out/provider-layout.png"
timeout 15 adb pull /data/local/tmp/vento-provider-lte.png "$out/provider-lte.png"

timeout 15 adb pull /data/local/tmp/vento-provider-unavailable.png "$out/provider-unavailable.png"
test -s "$out/provider-unavailable.png"
python3 "$root/.github/scripts/verify-provider-unavailable-pixels.py" "$out/provider-unavailable.png" "$ocr_dir"
