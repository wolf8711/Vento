#!/usr/bin/env bash
# Disposable local leak matrix; no subscriber data or external relay.
set -euo pipefail
api="${1:?API}"; image="${2:?image}"; apk_dir="${3:?APK dir}"
out="$RUNNER_TEMP/vento-leak-api-$api"
mkdir -p "$out"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?missing SDK}}"
sdkmanager="$(find "$sdk/cmdline-tools" -type f -name sdkmanager | head -n 1)"
avdmanager="$(find "$sdk/cmdline-tools" -type f -name avdmanager | head -n 1)"
export PATH="$sdk/platform-tools:$sdk/emulator:$PATH"
export ANDROID_AVD_HOME="$RUNNER_TEMP/vento-leak-avd"
export ANDROID_USER_HOME="$RUNNER_TEMP/vento-leak-android"
export ANDROID_SERIAL=emulator-5580
mkdir -p "$ANDROID_AVD_HOME" "$ANDROID_USER_HOME"
(cd "$apk_dir" && sha256sum --check SHA256SUMS)
sha256sum "$apk_dir/"{app-debug,probe}.apk | tee "$out/apk-sha256.txt"
cp "$apk_dir/"*-signer.txt "$out/"
printf '%s\n' "$image" > "$out/image.txt"
yes | "$sdkmanager" --licenses >/dev/null || true
"$sdkmanager" --install "platform-tools" "emulator" "$image"
sudo chmod 666 /dev/kvm
"$sdk/emulator/emulator" -accel-check
# Host Xray is the same pinned runtime binary from the candidate build.
host="$RUNNER_TEMP/vento-leak-host"
mkdir -p "$host"
core="$apk_dir/libxray-linux-x64/xray"
chmod +x "$core"
cat > "$host/config.json" <<'JSON'
{
  "log":{"loglevel":"warning"},
  "inbounds":[
    {"listen":"127.0.0.1","port":39081,"protocol":"vless","settings":{"clients":[{"id":"b020a110-e78c-4c64-a819-dfcd29b82ea8"}],"decryption":"none"},"streamSettings":{"network":"tcp"}},
    {"listen":"127.0.0.1","port":39082,"protocol":"shadowsocks","settings":{"method":"aes-128-gcm","password":"qa-local-password","network":"tcp,udp"}}
  ],
  "outbounds":[{"protocol":"socks","settings":{"address":"127.0.0.1","port":39090}}]
}
JSON
sudo -n python3 experiments/xray-android/qa/leak-peers.py --out "$out/peer.jsonl" > "$out/peer-server.log" 2>&1 &
peer_pid=$!
"$core" run -config "$host/config.json" -set-dns=false > "$out/host-core.log" 2>&1 &
core_pid=$!
emu_pid=""
cleanup() {
  timeout 15 adb logcat -d -t 20000 > "$out/logcat.txt" 2>&1 || true
  timeout 15 adb shell dumpsys connectivity > "$out/connectivity.txt" 2>&1 || true
  timeout 10 adb shell ip addr > "$out/interfaces.txt" 2>&1 || true
  timeout 10 adb emu kill >/dev/null 2>&1 || true
  if [[ -n "$emu_pid" ]]; then kill "$emu_pid" 2>/dev/null || true; wait "$emu_pid" 2>/dev/null || true; fi
  kill "$core_pid" 2>/dev/null || true
  sudo kill "$peer_pid" 2>/dev/null || true
}
trap cleanup EXIT
for n in $(seq 1 30);do
  grep -q LEAK_PEERS_READY "$out/peer-server.log" && break
  sleep 1
done
grep -q LEAK_PEERS_READY "$out/peer-server.log"
kill -0 "$core_pid"
echo no | timeout 60 "$avdmanager" create avd --force --name vento_leak \
    --path "$ANDROID_AVD_HOME/vento_leak.avd" --package "$image" --device pixel_2
# Force legacy virtual network capture, observable host aliases; capture Ethernet only.
"$sdk/emulator/emulator" -avd vento_leak -port 5580 -no-window -no-audio -no-snapshot -no-boot-anim \
    -gpu swiftshader_indirect -wipe-data -feature -WiFiPacketStream -dns-server 127.0.0.1 \
    -tcpdump "$out/physical.pcap" > "$out/emulator.log" 2>&1 &
emu_pid=$!
timeout 240 adb wait-for-device
for attempt in $(seq 1 100); do
  [[ "$(timeout 10 adb shell getprop sys.boot_completed | tr -d '\r')" == "1" ]] && break
  sleep 3
done
[[ "$(adb shell getprop sys.boot_completed | tr -d '\r')" == "1" ]]
[[ "$(adb shell getprop ro.build.version.sdk | tr -d '\r')" == "$api" ]]
if (( api >= 36 )); then sleep 20; fi
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
adb shell getprop ro.build.fingerprint > "$out/android-fingerprint.txt"
adb logcat -G 16M || true
adb shell input keyevent 82
adb shell wm dismiss-keyguard || true
adb shell settings put global window_animation_scale 0
adb shell settings put global transition_animation_scale 0
adb shell settings put global animator_duration_scale 0
adb shell settings put global private_dns_mode off
adb shell settings put system screen_off_timeout 1800000
adb shell settings get global private_dns_mode | tee "$out/private-dns-mode.txt"
adb shell settings get secure always_on_vpn_app | tee "$out/android-always-on.txt"
adb shell settings get secure always_on_vpn_lockdown | tee "$out/android-lockdown.txt"
timeout 90 adb install -t "$apk_dir/app-debug.apk"
timeout 60 adb install "$apk_dir/probe.apk"
adb shell pm list packages -U | grep -E '^package:(org.vento.xraylab.safety|com.vento.leakprobe) uid:' | tee "$out/independent-uids.txt"
test "$(awk -F'uid:' '{print $2}' "$out/independent-uids.txt" | sort -u | wc -l)" -eq 2
adb shell cmd appops set org.vento.xraylab.safety ACTIVATE_VPN allow
# Foreground preflight. Dismiss only independently confirmed launcher ANR, never an app ANR.
adb shell am start -W -n org.vento.xraylab.safety/org.vento.xraylab.TestActivity
OUT_DIR="$out" timeout 80 python3 - <<'PY'
import os,re,subprocess,time,xml.etree.ElementTree as ET
out=os.environ["OUT_DIR"]
def adb(*args,timeout=12):return subprocess.check_output(["adb",*args],stderr=subprocess.STDOUT,timeout=timeout)
for attempt in range(10):
    try:
        adb("shell","uiautomator","dump","/data/local/tmp/vento-preflight.xml",timeout=10)
        raw=adb("exec-out","cat","/data/local/tmp/vento-preflight.xml")
        nodes=list(ET.fromstring(raw).iter("node"))
        open(out+"/preflight.xml","wb").write(raw)
    except (subprocess.SubprocessError,ET.ParseError):
        time.sleep(1);continue
    texts=[n.attrib.get("text","").lower().replace("’","'") for n in nodes]
    if "quickstep isn't responding" in texts:
        open(out+"/quickstep-anr.png","wb").write(adb("exec-out","screencap","-p"))
        button=next((n for n in nodes if n.attrib.get("text")=="Close app"),None)
        if button is None:raise RuntimeError("Known launcher modal lacks Close app")
        b=list(map(int,re.findall(r"\d+",button.attrib.get("bounds",""))))
        adb("shell","input","tap",str((b[0]+b[2])//2),str((b[1]+b[3])//2))
        time.sleep(2);adb("shell","am","start","-W","-n","org.vento.xraylab.safety/org.vento.xraylab.TestActivity");continue
    resumed=adb("shell","dumpsys","activity","activities").decode(errors="replace")
    if any("org.vento.xraylab.safety/" in x for x in resumed.splitlines() if "ResumedActivity" in x or "topResumedActivity" in x) and any(n.attrib.get("package")=="org.vento.xraylab.safety" and n.attrib.get("content-desc")=="Добавить подписку" for n in nodes):
        print("Vento foreground preflight PASS");break
    time.sleep(1)
else:raise RuntimeError("Vento foreground preflight failed")
PY
set +e
timeout 180 adb shell am instrument -w -r -e leakOnly true org.vento.xraylab.safety/org.vento.xraylab.UserAppInstrumentation 2>&1 | tee "$out/fixture.txt"
fixture_code=${PIPESTATUS[0]}
set -e
if ! grep -Fxq 'APP_FAILURES=0' "$out/fixture.txt" || ! grep -Fxq 'PASS Independent UID dual-stack VLESS/Shadowsocks/dead manual TUN' "$out/fixture.txt";then fixture_code=1;fi
adb logcat -d -s VentoLeakClient:I > "$out/leak-client-first.txt" || true
# Real Android system settings UI, no secure-setting writes.
lock_code=1
if (( fixture_code==0 ));then
  set +e
  python3 experiments/xray-android/qa/enable-lockdown.py 2>&1 | tee "$out/lockdown-settings.txt"
  settings_code=${PIPESTATUS[0]}
  if (( settings_code==0 ));then
    timeout 240 adb shell am instrument -w -r -e leakLockdownOnly true org.vento.xraylab.safety/org.vento.xraylab.UserAppInstrumentation 2>&1 | tee "$out/lock-fixture.txt"
    lock_code=${PIPESTATUS[0]}
    if ! grep -Fxq 'APP_FAILURES=0' "$out/lock-fixture.txt" || ! grep -Fxq 'PASS Independent UID system lockdown startup and dead TUN' "$out/lock-fixture.txt";then lock_code=1;fi
  fi
  set -e
fi
adb logcat -d -s VentoLeakClient:I > "$out/leak-client-lock.txt" || true
trap - EXIT
cleanup
set +e
python3 experiments/xray-android/qa/leak-analyze.py "$out" | tee "$out/isolation-summary.txt"
analysis_code=${PIPESTATUS[0]}
set -e
echo "fixture_code=$fixture_code lockdown_code=$lock_code analyzer_code=$analysis_code" | tee "$out/result.txt"
if ((fixture_code!=0 || lock_code!=0 || analysis_code!=0));then exit 1;fi
