#!/usr/bin/env bash
# Exact previously rebuilt QA pair from #29 run 2, fresh API36 emulator.
# Debug QA signature; not the original production-signed release.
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
echo "be651d89f1da7a72a4d6fd527148536547fc275fe66a8e95e922137ba9c8e5e0  $app_apk" | sha256sum --check
echo "34e75cb54df62bee603e11b5211299003dca78e49f5dc4aa4231db71f2388263  $test_apk" | sha256sum --check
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
# API36's earlier fresh launcher hung during initial boot/media indexing.
# Let this disposable system settle before any target app instrumentation.
sleep 20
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
# Do NOT suppress ANRs. The previous API36 screenshot proved Quickstep
# (the launcher, not Vento) displayed its ANR modal over a rendered Vento Home.
# Dismiss only that explicitly identified launcher modal if present, capture it,
# and prove the target activity is foreground/accessibility-ready before tests.
preflight() {
  local label="$1"
  adb shell pm grant com.vento.vpn android.permission.POST_NOTIFICATIONS || return 1
  adb shell input keyevent 82 || return 1
  adb shell wm dismiss-keyguard || true
  adb shell am start -W -n com.vento.vpn/.MainActivity || return 1
  OUT_DIR="$out" LABEL="$label" timeout 80 python3 - <<'PY'
import os,re,subprocess,time,xml.etree.ElementTree as ET
out=os.environ["OUT_DIR"];label=os.environ["LABEL"]
def adb(*args,timeout=12):
    return subprocess.check_output(["adb",*args],stderr=subprocess.STDOUT,timeout=timeout)
def screenshot(name):
    open(out+"/"+name,"wb").write(adb("exec-out","screencap","-p"))
for attempt in range(10):
    try:
        adb("shell","uiautomator","dump","/data/local/tmp/vento-preflight.xml",timeout=10)
        raw=adb("exec-out","cat","/data/local/tmp/vento-preflight.xml")
        root=ET.fromstring(raw)
        open(out+"/"+label+"-preflight.xml","wb").write(raw)
    except (subprocess.SubprocessError,ET.ParseError):
        time.sleep(1);continue
    nodes=list(root.iter("node"))
    texts=[n.attrib.get("text","").lower().replace("’","'") for n in nodes]
    if "quickstep isn't responding" in texts:
        screenshot(label+"-quickstep-anr.png")
        button=next((n for n in nodes if n.attrib.get("text")=="Close app"),None)
        if button is None: raise RuntimeError("Quickstep modal present but Close app missing")
        b=list(map(int,re.findall(r"\d+",button.attrib.get("bounds",""))))
        if len(b)!=4: raise RuntimeError("Quickstep close control has no valid bounds")
        adb("shell","input","tap",str((b[0]+b[2])//2),str((b[1]+b[3])//2))
        print(label+": launcher_anr_dismissed=Quickstep only")
        time.sleep(2)
        adb("shell","am","start","-W","-n","com.vento.vpn/.MainActivity")
        continue
    resumed=adb("shell","dumpsys","activity","activities").decode(errors="replace")
    lines=[x for x in resumed.splitlines() if "ResumedActivity" in x or "topResumedActivity" in x]
    foreground=any("com.vento.vpn/" in x for x in lines)
    add=any(n.attrib.get("package")=="com.vento.vpn" and n.attrib.get("content-desc")=="Добавить" for n in nodes)
    if foreground and add:
        print(label+": foreground=com.vento.vpn/.MainActivity add_accessible=true")
        screenshot(label+"-preflight-ready.png")
        break
    time.sleep(1)
else:
    screenshot(label+"-preflight-failure.png")
    raise RuntimeError("Target UI not ready on clean emulator; no test assertion bypass")
PY
}
test_with_preflight() {
  local name="$1" deadline="$2"; shift 2
  if preflight "$name"; then
    run_check "$name" instrument "$name" "$deadline" "$@"
  else
    printf '%s\tFAIL (preflight)\n' "$name" | tee -a "$out/results.tsv"
    overall=1
  fi
}
test_with_preflight bulk-ping 240 -e class com.vento.vpn.platform.VentoBulkPingFixtureTest -e bulkPingFixture true
timeout 15 adb shell pm clear com.vento.vpn > "$out/clear-between.txt"
test_with_preflight headless-takeover 200 -e class com.vento.vpn.platform.VentoHeadlessTakeoverFixtureTest -e headlessTakeoverFixture true
timeout 15 adb shell pm clear com.vento.vpn > "$out/clear-before-lifecycle.txt"
test_with_preflight lifecycle 180 -e class com.vento.vpn.platform.VentoVpnLifecycleFixtureTest -e lifecycleFixture true
{ echo "### Android API $api exact previous QA pair fresh emulator"; echo; cat "$out/results.tsv"; } >> "$GITHUB_STEP_SUMMARY"
exit "$overall"
