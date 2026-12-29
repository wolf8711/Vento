#!/usr/bin/env bash
# Targeted isolated runtime gate; exact same optimized emulator APKs in every row.
set -euo pipefail
api="${1:?API level required}"
case "$api" in 29|30|31|32|33|34|35|36) ;; *) exit 2 ;; esac # Explicit disposable AOSP CI images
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
    # Dispose of the runtime-only overlay before killing this CI AVD.
    if [[ -n "${mounted_pids:-}" && -n "${ca_dir:-}" ]]; then
        for pid in $mounted_pids; do timeout 10 adb shell "nsenter --mount=/proc/$pid/ns/mnt -- umount '$ca_dir'" || true; done
    fi
    if [[ "${stage_created:-false}" == true ]]; then timeout 10 adb shell "rm -rf '$stage'" || true; fi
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
echo "CA_SETUP root" | tee "$out/ca-remount.txt"
timeout 30 adb root
timeout 60 adb wait-for-device
test "$(adb shell id -u | tr -d '\r')" = 0
hash="$(openssl x509 -in "$fixture/ca.pem" -subject_hash_old -noout | head -1)"
ca_sha="$(openssl x509 -in "$fixture/ca.pem" -outform DER | sha256sum | cut -d' ' -f1)"
# The exact client keeps platform TLS verification enabled. A test-only
# system CA is necessary, but AOSP images differ in remount support and
# Android 14+ may use the Conscrypt APEX instead of /system. Preserve all
# existing roots and bind a copy into the disposable emulator's zygote
# mount namespaces. Never modify real devices or loosen TLS verification.
ca_dir=/system/etc/security/cacerts
if (( api >= 34 )) && adb shell 'test -d /apex/com.android.conscrypt/cacerts && test -n "$(ls -A /apex/com.android.conscrypt/cacerts)"'; then
    ca_dir=/apex/com.android.conscrypt/cacerts
fi
printf '%s\n' "$ca_dir" > "$out/ca-directory.txt"
stage=/data/local/tmp/vento-fragment-ca
target="$stage/$hash.0"
adb shell "test ! -e '$stage' && mkdir '$stage'"
stage_created=true
adb shell "cp -R '$ca_dir/.' '$stage/' && test ! -e '$target'"
adb push "$fixture/ca.pem" "$target"
# Use the exact SELinux labels of an existing system certificate and its
# directory; no permissive mode or policy changes.
dir_context="$(adb shell "ls -Zd '$ca_dir'" | awk '{print $1}' | tr -d '\r')"
file_context="$(adb shell "ls -Z '$ca_dir' | head -1" | awk '{print $1}' | tr -d '\r')"
[[ "$dir_context" == u:object_r:* && "$file_context" == u:object_r:* ]]
adb shell "chown -R root:root '$stage' && chmod 755 '$stage' && chmod 644 '$stage'/* && chcon '$dir_context' '$stage' && chcon '$file_context' '$stage'/*"
adb shell cat "$target" | openssl x509 -outform DER | sha256sum | grep -Fx "$ca_sha  -"
adb shell am force-stop com.vento.vpn
# pidof may emit a bogus 0 for a missing secondary zygote on 64-bit-only images.
# Enumerate the live process table and validate real positive PID namespaces.
adb shell 'ps -A -o PID,NAME' | tr -d '\r' > "$out/zygote-processes.txt"
zygotes="$(awk '$1 ~ /^[0-9]+$/ && $1 > 1 && ($2=="zygote" || $2=="zygote64") {print $1}' "$out/zygote-processes.txt")"
[[ -n "$zygotes" ]]
mounted_pids=""
for pid in $zygotes; do
    [[ "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 ]]
    echo "CA_NAMESPACE pid=$pid" | tee -a "$out/ca-namespaces.txt"
    adb shell "test -e /proc/$pid/ns/mnt"
    # Android 14 Toybox may resolve -t to PID 0. Use the documented
    # explicit namespace file, verified against the live process table.
    # Verify the tool really entered this exact namespace before any mount.
    expected_ns="$(adb shell "readlink /proc/$pid/ns/mnt" | tr -d '\r')"
    [[ "$expected_ns" =~ ^mnt:\[[0-9]+\]$ ]]
    entered_ns="$(adb shell "nsenter --mount=/proc/$pid/ns/mnt -- readlink /proc/self/ns/mnt" | tr -d '\r')"
    [[ "$entered_ns" == "$expected_ns" ]]
    # Distinct zygotes may share a mount namespace; avoid stacking mounts.
    if ! adb shell "nsenter --mount=/proc/$pid/ns/mnt -- test -f '$ca_dir/$hash.0'"; then
        adb shell "nsenter --mount=/proc/$pid/ns/mnt -- mount -o bind '$stage' '$ca_dir'"
        mounted_pids="$mounted_pids $pid"
    fi
    adb shell "nsenter --mount=/proc/$pid/ns/mnt -- ls -lZ '$ca_dir/$hash.0'" | tee -a "$out/ca-install.txt"
    adb shell "nsenter --mount=/proc/$pid/ns/mnt -- cat '$ca_dir/$hash.0'" | openssl x509 -outform DER | sha256sum | grep -Fx "$ca_sha  -"
done
# CA is added only in this AVD, killed by the exit trap. The app still
# independently asserts the exact digest and system: alias before testing.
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
