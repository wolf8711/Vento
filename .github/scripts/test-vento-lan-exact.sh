#!/usr/bin/env bash
# Exact already-built #2118 optimized x86_64 APK. All network peers and devices disposable.
set -euo pipefail
api="${1:?API}";image="${2:?Image}";apk_dir="${3:?APK dir}"
out="$RUNNER_TEMP/vento-lan-api-$api"
mkdir -p "$out"
printf '%s  %s\n' 4106f660530339f7cf060bdd6e0c818c96bf880ed04b1d267995001509e5d070 "$apk_dir/target.apk" cd4325e26e0534c2a5538b50abf6de92614d53a3af8033d1374177d1527a7721 "$apk_dir/test.apk" | sha256sum -c
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?missing SDK}}"
sdkmanager="$(find "$sdk/cmdline-tools" -type f -name sdkmanager | head -n 1)"
avdmanager="$(find "$sdk/cmdline-tools" -type f -name avdmanager | head -n 1)"
export PATH="$sdk/platform-tools:$sdk/emulator:$PATH"
export ANDROID_AVD_HOME="$RUNNER_TEMP/vento-lan-avd"
export ANDROID_USER_HOME="$RUNNER_TEMP/vento-lan-android"
export ANDROID_SERIAL=emulator-5580
mkdir -p "$ANDROID_AVD_HOME" "$ANDROID_USER_HOME"
yes | "$sdkmanager" --licenses >/dev/null || true
"$sdkmanager" --install "platform-tools" "emulator" "platforms;android-36" "build-tools;36.0.0" "$image"
bash .github/scripts/build-vento-lanprobe.sh "$apk_dir"
"$sdk/build-tools/36.0.0/apksigner" verify --print-certs "$apk_dir/target.apk" > "$out/target-signer.txt"
cp "$apk_dir/probe-signer.txt" "$out/"
a="$(sed -n 's/^Signer #1 certificate SHA-256 digest: //p' "$out/target-signer.txt")"
b="$(sed -n 's/^Signer #1 certificate SHA-256 digest: //p' "$out/probe-signer.txt")"
test -n "$a" && test -n "$b" && test "$a" != "$b"
sha256sum "$apk_dir/"{target,test,probe}.apk | tee "$out/apk-sha256.txt"
printf '%s\n' "$image" > "$out/image.txt"
python3 .github/scripts/vento-lan-host-public.py "$out/host-public.json"
sudo chmod 666 /dev/kvm
"$sdk/emulator/emulator" -accel-check
sudo -n python3 .github/scripts/vento-lan-peers.py --out "$out/peer.jsonl" > "$out/peer-server.log" 2>&1 &
peer_pid=$!
emu_pid=""
cleanup() {
  timeout 25 adb logcat -d -t 60000 > "$RUNNER_TEMP/lan-raw-$api" 2>&1 || true
  python3 - "$RUNNER_TEMP/lan-raw-$api" "$RUNNER_TEMP/lan-secrets-$api" "$out/logcat.txt" <<'PY'
import pathlib,sys
raw,secret,out=map(pathlib.Path,sys.argv[1:])
data=raw.read_bytes() if raw.exists() else b""
for password in secret.read_bytes().splitlines() if secret.exists() else []:
    if password: data=data.replace(password,b"[redacted]")
out.write_bytes(data)
raw.unlink(missing_ok=True)
secret.unlink(missing_ok=True)
PY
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
  > "$out/emulator.log" 2>&1 &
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
timeout 60 adb install "$apk_dir/probe.apk"
for i in 1 2 3;do if adb root;then break;fi;sleep 3;timeout 60 adb wait-for-device;done
timeout 60 adb wait-for-device
[[ "$(adb shell id -u | tr -d '\r')" == "0" ]]
adb shell pm list packages -U | grep -E '^package:com.vento.(vpn|lanprobe) uid:' | tee "$out/independent-uids.txt"
test "$(awk -F'uid:' '{print $2}' "$out/independent-uids.txt" | sort -u | wc -l)" -eq 2
if ((api>=33));then adb shell pm grant com.vento.vpn android.permission.POST_NOTIFICATIONS;fi
# Notification grant is explicit fixture setup only; system VPN consent is still the actual UI.
if [[ "${LAN_WALKTHROUGH_ONLY:-0}" == 1 ]]; then
  timeout 60 adb install -r -t "$apk_dir/test.apk"
  timeout 180 adb shell am instrument -w -e class "com.vento.vpn.platform.VentoUpgradeTransactionTest#upgradePhase" -e upgradePhase layout com.vento.vpn.test/androidx.test.runner.AndroidJUnitRunner | tee "$out/exact-layout-native.txt"
  grep -F "OK (1 test)" "$out/exact-layout-native.txt"
  for n in vento-provider-layout.png vento-provider-auto.png vento-provider-lte.png vento-provider-unavailable.png; do timeout 10 adb pull "/data/local/tmp/$n" "$out/$n" || true; done
  for n in $(seq 0 7);do timeout 10 adb pull "/data/local/tmp/vento-provider-auto-frame-$n.png" "$out/" || true;done
fi
set +e
timeout 750 python3 .github/scripts/vento-lan-ui.py "$out" "$RUNNER_TEMP/lan-secrets-$api" | tee "$out/ui-run.txt"
ui_code=${PIPESTATUS[0]}
set -e
trap - EXIT
cleanup
set +e
python3 .github/scripts/vento-lan-analyze.py "$out" | tee "$out/analysis.txt"
analysis_code=${PIPESTATUS[0]}
set -e
echo "ui_code=$ui_code analyzer_code=$analysis_code" | tee "$out/result.txt"
if ((ui_code!=0 || analysis_code!=0));then exit 1;fi
