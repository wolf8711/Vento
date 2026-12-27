#!/usr/bin/env bash
# Same-source optimized QA target/test pair. These use a matching disposable
# debug signer, not the original #2097 artifact's signature.
set -euo pipefail
api="${1:?API level required}"
image="${2:?SDK image required}"
apk_dir="${3:?APK artifact directory required}"
out="${RUNNER_TEMP:?}/vento-ui-qa-api-${api}"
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
(cd "$apk_dir" && sha256sum --check SHA256SUMS)
cp "$apk_dir/signer-sha256.txt" "$out/"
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
    timeout 15 adb logcat -d -t 8000 > "$out/logcat.txt" 2>&1 || true
    timeout 15 adb shell dumpsys package com.vento.vpn > "$out/package.txt" 2>&1 || true
    for name in vento-bulk-ping-qa vento-bulk-ping-start-failure; do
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
# Both instrumentations run the real installed UI of the same production
# source. Clear only this disposable emulator's app data between fixtures.
if [[ "$api" == "29" || "$api" == "33" || "$api" == "36" ]]; then
  run_check bulk-ping instrument bulk-ping 240 -e class com.vento.vpn.platform.VentoBulkPingFixtureTest -e bulkPingFixture true
  timeout 15 adb shell pm clear com.vento.vpn > "$out/clear-between.txt"
  run_check headless-takeover instrument headless-takeover 200 -e class com.vento.vpn.platform.VentoHeadlessTakeoverFixtureTest -e headlessTakeoverFixture true
  timeout 15 adb shell pm clear com.vento.vpn > "$out/clear-before-lifecycle.txt"
fi
run_check lifecycle instrument lifecycle 180 -e class com.vento.vpn.platform.VentoVpnLifecycleFixtureTest -e lifecycleFixture true
# The original #2097 upgrade succeeded, but its final walkthrough overscrolled
# a settings item. Verify actual navigation by slow short swipes on the exact
# original target APK in API33, independently of our separately signed QA pair.
exact_settings() {
  local exact_dir="${4:-${RUNNER_TEMP}/vento-exact-2097}"
  [[ -f "$exact_dir/target.apk" ]] || return 1
  echo "cd64120cc4f3ca6804885c477874fa10ee03d4e91ee5080c3fd8807c8b4ac308  $exact_dir/target.apk" | sha256sum --check || return 1
  echo "ce0941fd538d8ab14d421838d32dcac868af4b45f6f8c1f2f274c8012c611  $exact_dir/test.apk" | sha256sum --check || return 1
  adb uninstall com.vento.vpn.test || return 1
  adb uninstall com.vento.vpn || return 1
  timeout 90 adb install -t "$exact_dir/target.apk" || return 1
  adb shell pm grant com.vento.vpn android.permission.POST_NOTIFICATIONS || return 1
  adb shell input keyevent 82
  adb shell am start -W -n com.vento.vpn/.MainActivity || return 1
  OUT_DIR="$out" timeout 180 python3 - <<'PY'
import os, re, subprocess, time, xml.etree.ElementTree as ET
out=os.environ["OUT_DIR"]
def adb(*args,timeout=12):
    return subprocess.check_output(["adb",*args],stderr=subprocess.STDOUT,timeout=timeout)
def tree():
    for _ in range(3):
        try:
            adb("shell","uiautomator","dump","/data/local/tmp/vento-exact-settings.xml",timeout=10)
            raw=adb("exec-out","cat","/data/local/tmp/vento-exact-settings.xml")
            root=ET.fromstring(raw)
            open(out+"/exact-live-hierarchy.xml","wb").write(raw)
            return root
        except (subprocess.SubprocessError, ET.ParseError):
            time.sleep(.25)
    raise RuntimeError("Could not read real UI hierarchy")
def locate(root,label):
    for node in root.iter("node"):
        if node.attrib.get("text")==label or node.attrib.get("content-desc")==label:
            b=list(map(int,re.findall(r"\d+",node.attrib.get("bounds",""))))
            if len(b)==4 and b[2]>b[0] and b[3]>b[1]:
                return (b[0]+b[2])//2,(b[1]+b[3])//2
    return None
def click(pos):
    adb("shell","input","tap",str(pos[0]),str(pos[1]))
    time.sleep(.35)
def screenshot(name):
    open(out+"/"+name,"wb").write(adb("exec-out","screencap","-p"))
def wait_label(label,tries=10):
    for _ in range(tries):
        v=locate(tree(),label)
        if v:return v
        time.sleep(.2)
    raise RuntimeError("Missing real UI label: "+label)
try:
    click(wait_label("Настройки"))
    root=tree()
    target="Подробная проверка пинга"
    m=re.findall(r"(\d+)x(\d+)",adb("shell","wm","size").decode())
    w,h=map(int,m[-1])
    pos=None
    for _ in range(28):
        pos=locate(root,target)
        if pos: break
        adb("shell","input","swipe",str(w//2),str(h*73//100),str(w//2),str(h*51//100),"650")
        time.sleep(.15)
        root=tree()
    if not pos: raise RuntimeError("Setting missing after slow stepped real scroll")
    screenshot("exact-settings-ping.png")
    click(pos)
    wait_label("Пинг")
    wait_label("Сохранённые серверы")
    screenshot("exact-ping-screen.png")
    print("exact_2097_settings_ping_visible_and_opened=true")
except Exception:
    try:screenshot("exact-settings-failure.png")
    except Exception:pass
    raise
PY
}
if [[ "$api" == "33" ]]; then
  run_check exact-2097-settings-navigation exact_settings
fi
{ echo "### Android API $api same-source QA-only build"; echo "These APKs were rebuilt together with a disposable debug signer, not the exact signed #2097 artifacts."; echo; cat "$out/results.tsv"; } >> "$GITHUB_STEP_SUMMARY"
exit "$overall"
