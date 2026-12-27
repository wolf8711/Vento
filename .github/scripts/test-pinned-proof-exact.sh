#!/usr/bin/env bash
# Exact corrected product optimized x86_64 APK. All network peers and devices disposable.
set -euo pipefail
api="${1:?API}";image="${2:?Image}";apk_dir="${3:?APK dir}"
out="$RUNNER_TEMP/vento-pinned-proof-api-$api"
mkdir -p "$out"
printf '%s  %s\n' 070b7b076d7fb9686b7f71642f3e0e0149d37fe8e073a0b6792c864a6c574436 "$apk_dir/target.apk" 8a99ea1afb2d92d2e7813fc9c24a44108715b65787e1d374f0480a9550082f63 "$apk_dir/test.apk" | sha256sum -c
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?missing SDK}}"
sdkmanager="$(find "$sdk/cmdline-tools" -type f -name sdkmanager | head -n 1)"
avdmanager="$(find "$sdk/cmdline-tools" -type f -name avdmanager | head -n 1)"
export PATH="$sdk/platform-tools:$sdk/emulator:$PATH"
export ANDROID_AVD_HOME="$RUNNER_TEMP/vento-lifecycle-avd"
export ANDROID_USER_HOME="$RUNNER_TEMP/vento-lifecycle-android"
export ANDROID_SERIAL=emulator-5580
mkdir -p "$ANDROID_AVD_HOME" "$ANDROID_USER_HOME"
yes | "$sdkmanager" --licenses >/dev/null || true
"$sdkmanager" --install "platform-tools" "emulator" "platforms;android-36" "build-tools;36.0.0" "$image"
"$sdk/build-tools/36.0.0/apksigner" verify --print-certs "$apk_dir/target.apk" > "$out/target-signer.txt"
sha256sum "$apk_dir/"{target,test}.apk | tee "$out/apk-sha256.txt"
printf '%s\n' "$image" > "$out/image.txt"
python3 .github/scripts/vento-lan-host-public.py "$out/host-public.json"
sudo chmod 666 /dev/kvm
"$sdk/emulator/emulator" -accel-check
sudo -n python3 .github/scripts/vento-lan-peers.py --out "$out/peer.jsonl" > "$out/peer-server.log" 2>&1 &
peer_pid=$!
emu_pid=""
cleanup() {
  timeout 25 adb logcat -d -t 60000 > "$out/logcat.txt" 2>&1 || true
  timeout 15 adb shell dumpsys connectivity > "$out/connectivity-final.txt" 2>&1 || true
  timeout 10 adb shell ip addr > "$out/interfaces-final.txt" 2>&1 || true
  timeout 15 adb shell dumpsys appwidget > "$out/appwidget-final.txt" 2>&1 || true
  timeout 10 adb emu kill >/dev/null 2>&1 || true
  if [[ -n "$emu_pid" ]];then kill "$emu_pid" 2>/dev/null || true;wait "$emu_pid" 2>/dev/null || true;fi
  sudo kill "$peer_pid" 2>/dev/null || true
}
trap cleanup EXIT
for n in $(seq 1 30);do grep -q LEAK_PEERS_READY "$out/peer-server.log" && break;sleep 1;done
grep -q LEAK_PEERS_READY "$out/peer-server.log"
echo no | timeout 60 "$avdmanager" create avd --force --name vento_lan --path "$ANDROID_AVD_HOME/vento_lan.avd" --package "$image" --device pixel_2
"$sdk/emulator/emulator" -avd vento_lan -port 5580 -no-window -no-audio -no-snapshot -no-boot-anim \
  -gpu swiftshader_indirect -wipe-data -feature -WiFiPacketStream -dns-server 127.0.0.1 \
  -tcpdump "$out/physical.pcap" > "$out/emulator.log" 2>&1 &
emu_pid=$!
timeout 240 adb wait-for-device
for attempt in $(seq 1 100);do
  [[ "$(timeout 10 adb shell getprop sys.boot_completed | tr -d '\r')" == "1" ]] && break
  sleep 3
done
[[ "$(adb shell getprop sys.boot_completed | tr -d '\r')" == "1" ]]
[[ "$(adb shell getprop ro.build.version.sdk | tr -d '\r')" == "$api" ]]
if ((api>=36));then sleep 20;fi
adb shell getprop ro.build.fingerprint > "$out/android-fingerprint.txt"
adb shell input keyevent 82
adb shell wm dismiss-keyguard || true
adb shell settings put global window_animation_scale 0
adb shell settings put global transition_animation_scale 0
adb shell settings put global animator_duration_scale 0
adb shell settings put global private_dns_mode off
adb shell settings put system screen_off_timeout 1800000
adb logcat -G 16M || true
timeout 90 adb install -t "$apk_dir/target.apk"
timeout 60 adb install -t "$apk_dir/test.apk"
for i in 1 2 3;do if adb root;then break;fi;sleep 3;timeout 60 adb wait-for-device;done
timeout 60 adb wait-for-device
[[ "$(adb shell id -u | tr -d '\r')" == "0" ]]
set +e
CHECK_API="$api" timeout 760 python3 .github/scripts/vento-negative-proof-ui.py "$out" | tee "$out/ui-run.txt"
code=${PIPESTATUS[0]}
set -e
trap - EXIT
cleanup
set +e
python3 .github/scripts/verify-pinned-proof.py "$out" | tee "$out/analysis.txt"
analysis=${PIPESTATUS[0]}
set -e
echo "ui_code=$code analysis_code=$analysis" | tee "$out/result.txt"
if ((code!=0||analysis!=0));then exit 1;fi
