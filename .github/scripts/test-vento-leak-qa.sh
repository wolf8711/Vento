#!/usr/bin/env bash
# Disposable local leak matrix; no subscriber data or external relay.
set -euo pipefail
api="${1:?API}"; image="${2:?image}"; apk_dir="${3:?APK dir}"
out="$RUNNER_TEMP/vento-guard-leak-api-$api"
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
sha256sum "$apk_dir/"{target,test,probe}.apk | tee "$out/apk-sha256.txt"
cp "$apk_dir/signer-sha256.txt" "$out/"
printf '%s\n' "$image" > "$out/image.txt"
yes | "$sdkmanager" --licenses >/dev/null || true
"$sdkmanager" --install "platform-tools" "emulator" "$image"
sudo chmod 666 /dev/kvm
"$sdk/emulator/emulator" -accel-check
# Host sing-box uses the same pinned upstream version as Vento, with local-only
# inbounds and an observation sink as its sole outbound. No actual Internet relay.
host="$RUNNER_TEMP/vento-leak-host"
mkdir -p "$host"
curl --fail --location --retry 4 --retry-delay 4 'https://github.com/Leadaxe/sing-box-lx/releases/download/v1.14.7-lx.48/sing-box-1.14.7-lx.48-linux-amd64.tar.gz' -o "$host/core.tar.gz"
echo "970058caee536ccf6203b4a9dcaede68908f831db481db1492e05bc0971667bf  $host/core.tar.gz" | sha256sum --check
tar xzf "$host/core.tar.gz" -C "$host"
core="$(find "$host" -type f -name sing-box | head -n 1)"
test -x "$core"
cat > "$host/config.json" <<'JSON'
{
 "log":{"level":"warn"},
 "inbounds":[
   {"type":"vless","tag":"vless-local","listen":"127.0.0.1","listen_port":39081,"users":[{"uuid":"11111111-2222-4333-8444-555555555555"}]},
   {"type":"shadowsocks","tag":"ss-local","listen":"127.0.0.1","listen_port":39082,"method":"aes-128-gcm","password":"qa-local-password"}
 ],
 "outbounds":[{"type":"socks","tag":"observer","server":"127.0.0.1","server_port":39090,"version":"5"}],
 "route":{"final":"observer"}
}
JSON
sudo -n python3 .github/scripts/vento-leak-peers.py --out "$out/peer.jsonl" > "$out/peer-server.log" 2>&1 &
peer_pid=$!
"$core" check -c "$host/config.json"
"$core" run -c "$host/config.json" > "$out/host-core.log" 2>&1 &
core_pid=$!
emu_pid=""
cleanup() {
  timeout 20 adb logcat -d -t 50000 > "$out/logcat.txt" 2>&1 || true
  timeout 15 adb shell dumpsys connectivity > "$out/connectivity.txt" 2>&1 || true
  timeout 10 adb shell ip addr > "$out/interfaces.txt" 2>&1 || true
  timeout 10 adb shell settings get secure always_on_vpn_app > "$out/android-always-on-after.txt" 2>&1 || true
  timeout 10 adb shell settings get secure always_on_vpn_lockdown > "$out/android-lockdown-after.txt" 2>&1 || true
  timeout 10 adb exec-out screencap -p > "$out/final-screen.png" 2>/dev/null || true
  timeout 10 adb shell uiautomator dump /data/local/tmp/vento-final.xml >/dev/null 2>&1 || true
  timeout 10 adb exec-out cat /data/local/tmp/vento-final.xml > "$out/final-ui.xml" 2>/dev/null || true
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
adb shell getprop ro.build.fingerprint > "$out/android-fingerprint.txt"
adb shell input keyevent 82
adb shell wm dismiss-keyguard || true
adb shell settings put global window_animation_scale 0
adb shell settings put global transition_animation_scale 0
adb shell settings put global animator_duration_scale 0
adb shell settings put global private_dns_mode off
adb logcat -G 16M || true
adb shell settings put system screen_off_timeout 1800000
adb shell settings get global private_dns_mode | tee "$out/private-dns-mode.txt"
adb shell settings get secure always_on_vpn_app | tee "$out/android-always-on.txt"
adb shell settings get secure always_on_vpn_lockdown | tee "$out/android-lockdown.txt"
timeout 90 adb install -t "$apk_dir/target.apk"
timeout 60 adb install -t "$apk_dir/test.apk"
timeout 60 adb install "$apk_dir/probe.apk"
adb shell pm list packages -U | grep -E '^package:com.vento.(vpn|leakprobe) uid:' | tee "$out/independent-uids.txt"
test "$(awk -F'uid:' '{print $2}' "$out/independent-uids.txt" | sort -u | wc -l)" -eq 2
if (( api >= 33 )); then adb shell pm grant com.vento.vpn android.permission.POST_NOTIFICATIONS; fi
# Foreground preflight. Dismiss only independently confirmed launcher ANR, never an app ANR.
adb shell am start -W -n com.vento.vpn/.MainActivity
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
        time.sleep(2);adb("shell","am","start","-W","-n","com.vento.vpn/.MainActivity");continue
    resumed=adb("shell","dumpsys","activity","activities").decode(errors="replace")
    if any("com.vento.vpn/" in x for x in resumed.splitlines() if "ResumedActivity" in x or "topResumedActivity" in x) and any(n.attrib.get("package")=="com.vento.vpn" and n.attrib.get("content-desc")=="Добавить" for n in nodes):
        print("Vento foreground preflight PASS");break
    time.sleep(1)
else:raise RuntimeError("Vento foreground preflight failed")
PY
diagnostic_code=0
if [[ "$api" == 29 || "$api" == 33 || "$api" == 36 ]]; then
  set +e
  timeout 180 adb shell am instrument -w -r -e class com.vento.vpn.platform.VentoDiagnosticLeakFixtureTest -e diagnosticLeakFixture true com.vento.vpn.test/androidx.test.runner.AndroidJUnitRunner 2>&1 | tee "$out/diagnostic.txt"
  diagnostic_code=${PIPESTATUS[0]}
  set -e
  if ! grep -Eq '^OK \(1 test\)' "$out/diagnostic.txt" || grep -Eq 'FAILURES!!!|INSTRUMENTATION_FAILED|Process crashed' "$out/diagnostic.txt";then diagnostic_code=1;fi
  timeout 20 adb shell pm clear com.vento.vpn | tee "$out/clear-after-diagnostic.txt"
  if (( api >= 33 )); then adb shell pm grant com.vento.vpn android.permission.POST_NOTIFICATIONS; fi
  adb shell am start -W -n com.vento.vpn/.MainActivity
fi
set +e
timeout 360 adb shell am instrument -w -r -e class com.vento.vpn.platform.VentoLeakIsolationFixtureTest -e leakFixture true com.vento.vpn.test/androidx.test.runner.AndroidJUnitRunner 2>&1 | tee "$out/fixture.txt"
fixture_code=${PIPESTATUS[0]}
set -e
if ! grep -Eq '^OK \(1 test\)' "$out/fixture.txt" || grep -Eq 'FAILURES!!!|INSTRUMENTATION_FAILED|Process crashed' "$out/fixture.txt"; then fixture_code=1;fi
trap - EXIT
cleanup
set +e
python3 .github/scripts/vento-leak-analyze.py "$out" | tee "$out/isolation-summary.txt"
analysis_code=${PIPESTATUS[0]}
set -e
echo "fixture_code=$fixture_code analyzer_code=$analysis_code diagnostic_code=$diagnostic_code" | tee "$out/result.txt"
if ((fixture_code!=0 || analysis_code!=0 || diagnostic_code!=0));then exit 1;fi
