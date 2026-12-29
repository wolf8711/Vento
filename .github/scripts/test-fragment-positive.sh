#!/usr/bin/env bash
# Targeted isolated runtime gate; exact same optimized emulator APKs in every row.
set -euo pipefail
api="${1:?API level required}"
case "$api" in 29|30|33|34|36) ;; *) exit 2 ;; esac # Explicit disposable AOSP CI images
image="${2:?SDK image required}"
apk_dir="${3:?APK artifact directory required}"
out="${RUNNER_TEMP:?}/vento-fragment-positive-api-${api}"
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
    -gpu swiftshader_indirect -wipe-data -writable-system > "$out/emulator.log" 2>&1 &
emu_pid=$!
cleanup() {
    if [[ -n "${fixture:-}" ]]; then cp "$fixture"/*.log "$out/" 2>/dev/null || true; fi
    timeout 15 adb logcat -d -t 3500 > "$out/logcat.txt" 2>&1 || true
    timeout 15 adb shell dumpsys package com.vento.vpn > "$out/package.txt" 2>&1 || true
    if [[ "${ca_installed:-false}" == true ]]; then timeout 10 adb shell rm -f "$target" || true; fi
    timeout 10 adb emu kill >/dev/null 2>&1 || true
    kill "$emu_pid" 2>/dev/null || true
    if [[ -n "${peer_pid:-}" ]]; then kill "$peer_pid" 2>/dev/null || true; fi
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
adb shell getprop ro.product.cpu.abilist | tr -d '\r' | tee "$out/android-abi.txt"
grep -Eq '(^|,)x86_64(,|$)' "$out/android-abi.txt"
adb shell input keyevent 82
adb shell settings put global window_animation_scale 0
adb shell settings put global transition_animation_scale 0
adb shell settings put global animator_duration_scale 0
adb shell settings put system screen_off_timeout 1800000
adb shell settings put secure show_ime_with_hard_keyboard 1
timeout 90 adb install -t "$app_apk"
timeout 60 adb install -t "$test_apk"

# Only the disposable AOSP CI emulator may receive an ephemeral test CA.
test "${GITHUB_ACTIONS:-}" = true
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
fixture="$RUNNER_TEMP/vento-fragment-peer"
mkdir -p "$fixture"
curl -fsSL --retry 4 https://github.com/Leadaxe/sing-box-lx/releases/download/v1.14.7-lx.48/sing-box-1.14.7-lx.48-linux-amd64.tar.gz -o "$RUNNER_TEMP/core.tgz"
echo "970058caee536ccf6203b4a9dcaede68908f831db481db1492e05bc0971667bf  $RUNNER_TEMP/core.tgz" | sha256sum -c
tar -xzf "$RUNNER_TEMP/core.tgz" -C "$RUNNER_TEMP"
core="$RUNNER_TEMP/sing-box-1.14.7-lx.48-linux-amd64/sing-box"
echo "f6d62d8d3efbdd1eb18e884b1dee6454850a69251056b29b2d3bcd74d93bb699  $core" | sha256sum -c
python3 .github/scripts/fragment_peer.py "$core" "$fixture" > "$out/peer.log" 2>&1 &
peer_pid=$!
for i in {1..300}; do test -f "$fixture/ready" && break; kill -0 "$peer_pid"; sleep .2; done
test -f "$fixture/ready"
for p in vless vmess trojan http; do grep -Fx "PEER_PREFLIGHT_PASS $p" "$out/peer.log"; done
adb root
timeout 30 adb wait-for-device
test "$(adb shell id -u | tr -d '\r')" = 0
hash="$(openssl x509 -in "$fixture/ca.pem" -subject_hash_old -noout | head -1)"
ca_sha="$(openssl x509 -in "$fixture/ca.pem" -outform DER | sha256sum | cut -d' ' -f1)"
# The previous run installed a *user* CA: AndroidCAStore enumerated it,
# but the exact native core rejected it as an unknown authority. Model
# ordinary public TLS here using one ephemeral *system* trust anchor.
# This is only an AOSP CI AVD, never a production device or build.
target="/system/etc/security/cacerts/$hash.0"
if ! timeout 60 adb remount > "$out/ca-remount.txt" 2>&1 || ! grep -qi 'remount succeeded' "$out/ca-remount.txt"; then
    # Some userdebug images require one reboot for the disposable overlay.
    timeout 30 adb disable-verity >> "$out/ca-remount.txt" 2>&1
    timeout 15 adb reboot
    timeout 240 adb wait-for-device
    for attempt in $(seq 1 80); do
        [[ "$(timeout 10 adb shell getprop sys.boot_completed | tr -d '\r')" == "1" ]] && break
        sleep 3
    done
    [[ "$(adb shell getprop sys.boot_completed | tr -d '\r')" == "1" ]]
    test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
    adb root
    timeout 30 adb wait-for-device
    test "$(adb shell id -u | tr -d '\r')" = 0
    timeout 60 adb remount >> "$out/ca-remount.txt" 2>&1
fi
adb shell "test -d /system/etc/security/cacerts && test ! -e '$target'"
adb push "$fixture/ca.pem" "$target"
ca_installed=true
adb shell "chown root:root '$target' && chmod 644 '$target' && restorecon '$target'"
adb shell ls -lZ "$target" > "$out/ca-install.txt"
adb shell cat "$target" | openssl x509 -outform DER | sha256sum | grep -Fx "$ca_sha  -"
adb shell am force-stop com.vento.vpn
adb shell cmd appops set com.vento.vpn ACTIVATE_VPN allow
if (( api >= 33 )); then adb shell pm grant com.vento.vpn android.permission.POST_NOTIFICATIONS; fi
adb logcat -c
set +e
timeout 300 adb shell am instrument -w -r -e class com.vento.vpn.platform.FragmentPositiveTunFixtureTest \
  -e positiveFragmentFixture true -e fixtureCaSha256 "$ca_sha" \
  com.vento.vpn.test/androidx.test.runner.AndroidJUnitRunner | tee "$out/positive.txt"
rc=${PIPESTATUS[0]}
set -e
adb logcat -d -s 'VentoFixture:I' 'VentoFixtureJournal:I' '*:S' > "$out/witness.txt"
test "$rc" = 0
grep -Eq '^OK \(1 test\)' "$out/positive.txt"
python3 - "$out/peer.log" "$out/witness.txt" <<'WITNESS'
import collections,pathlib,re,sys
peer=pathlib.Path(sys.argv[1]).read_text(); app=pathlib.Path(sys.argv[2]).read_text()
rows=re.findall(r'FRAGMENT_POSITIVE protocol=(\w+) enabled=(true|false) port=(\d+) nonce=([a-f0-9]{32})',app)
assert len(rows)==8 and len(set((p,e) for p,e,_,_ in rows))==8,rows
assert {(p,e) for p,e,_,_ in rows}=={(p,e) for p in ['VLESS','VMess','Trojan','HTTPS'] for e in ['true','false']}
payloads=collections.Counter(re.findall(r'^PEER_PAYLOAD ([a-f0-9]{32})$',peer,re.M))
records=collections.defaultdict(list)
for port,n in re.findall(r'^PEER_HELLO port=(\d+) records=(\d+)$',peer,re.M):records[port].append(int(n))
negative=re.findall(r'FRAGMENT_WRONG_HOST_BLOCKED nonce=([a-f0-9]{32})',app)
assert len(negative)==1 and payloads[negative[0]]==0
for p,e,port,nonce in rows:
    assert payloads[nonce]==1,(p,e,nonce,payloads[nonce])
    assert records[port] and all(x>=2 if e=='true' else x==1 for x in records[port]),(p,e,records[port])
    print('PEER_AND_TUN_PASS',p,e,records[port])
assert set(payloads)=={r[3] for r in rows},payloads
print('EXACT_TUN_POSITIVE=8 WRONG_HOST_BLOCKED=1')
WITNESS
