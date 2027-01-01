#!/usr/bin/env bash
# Exact already-built Xray 0.32, isolated synthetic emulator; public proof host only.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
image="${1:?image}"
LAB=/tmp/xray-lab
OUT="$LAB/api30-proof";mkdir -p "$OUT"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?missing SDK}}"
sdkmanager="$(find "$sdk/cmdline-tools" -type f -name sdkmanager | head -n 1)"
avdmanager="$(find "$sdk/cmdline-tools" -type f -name avdmanager | head -n 1)"
export PATH="$sdk/platform-tools:$sdk/emulator:$PATH"
export ANDROID_AVD_HOME="$RUNNER_TEMP/vento-xray-proof-avd" ANDROID_USER_HOME="$RUNNER_TEMP/vento-xray-proof-android" ANDROID_SERIAL=emulator-5580
mkdir -p "$ANDROID_AVD_HOME" "$ANDROID_USER_HOME"
yes | "$sdkmanager" --licenses >/dev/null || true
"$sdkmanager" --install "platform-tools" "emulator" "$image"
printf '%s\n' "$image" > "$OUT/image.txt"
sha256sum "$LAB/app-debug.apk" > "$OUT/apk.log"
(cd "$LAB" && sha256sum -c SHA256SUMS)
touch "$OUT/physical-dns.jsonl"
sudo chmod 666 /dev/kvm
sudo -n python3 experiments/xray-android/qa/api30-proof-dns.py "$OUT/physical-dns.jsonl" > "$OUT/dns-server.log" 2>&1 &
DNS_PID=$!
EMU_PID="";XRAY_PID="";HTTP_PID=""
cleanup(){
  timeout 20 adb logcat -d -t 20000 > "$OUT/android.log" 2>&1 || true
  timeout 15 adb shell dumpsys connectivity > "$OUT/connectivity-final.txt" 2>&1 || true
  timeout 10 adb emu kill >/dev/null 2>&1 || true
  if [[ -n "$EMU_PID" ]];then kill "$EMU_PID" 2>/dev/null || true;wait "$EMU_PID" 2>/dev/null || true;fi
  if [[ -n "$XRAY_PID" ]];then kill "$XRAY_PID" 2>/dev/null || true;fi
  if [[ -n "$HTTP_PID" ]];then kill "$HTTP_PID" 2>/dev/null || true;fi
  sudo kill "$DNS_PID" 2>/dev/null || true
  # PCAP can hold emulator system telemetry; retain filtered proof packet metadata only.
  if [[ -s "$LAB/physical.pcap" ]];then
    if command -v tcpdump >/dev/null;then tcpdump -nn -tt -r "$LAB/physical.pcap" 'port 53 or tcp port 443' 2>/dev/null | grep -Ei 'connectivitycheck\.gstatic\.com|www\.gstatic\.com|\.443:' > "$OUT/physical-proof-metadata.txt" || true;fi
    rm -f "$LAB/physical.pcap"
  fi
}
trap cleanup EXIT
for n in {1..20};do grep -q DNS_OBSERVER_READY "$OUT/dns-server.log" && break;sleep 1;done
grep -q DNS_OBSERVER_READY "$OUT/dns-server.log"
echo no | timeout 60 "$avdmanager" create avd --force --name vento_xray_proof --path "$ANDROID_AVD_HOME/vento_xray_proof.avd" --package "$image" --device pixel_2
"$sdk/emulator/emulator" -avd vento_xray_proof -port 5580 -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect -wipe-data -feature -WiFiPacketStream -dns-server 127.0.0.1 -tcpdump "$LAB/physical.pcap" > "$OUT/emulator.log" 2>&1 &
EMU_PID=$!
timeout 240 adb wait-for-device
for attempt in {1..100};do [[ "$(timeout 10 adb shell getprop sys.boot_completed | tr -d '\r')" = 1 ]] && break;sleep 3;done
test "$(adb shell getprop sys.boot_completed | tr -d '\r')" = 1
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
test "$(adb shell getprop ro.build.version.sdk | tr -d '\r')" = 30
adb shell getprop ro.build.fingerprint > "$OUT/android-fingerprint.txt"
adb shell input keyevent 82
adb shell wm dismiss-keyguard || true
adb shell settings put global window_animation_scale 0
adb shell settings put global transition_animation_scale 0
adb shell settings put global animator_duration_scale 0
adb shell svc wifi disable
adb shell svc data disable
adb shell settings put global private_dns_mode off
# Validation hostname separate from the product's proof domain. A disposable
# API30 image can reset all these SettingsProvider values across reboot.
# Apply before reboot AND read/apply after boot with interfaces down.
configure_validation(){
  adb shell settings put global captive_portal_https_url https://qa-validation.invalid/generate_204
  adb shell settings put global captive_portal_http_url http://qa-validation.invalid/generate_204
  adb shell settings put global captive_portal_fallback_url http://qa-validation.invalid/generate_204
  adb shell settings put global captive_portal_other_fallback_urls http://qa-validation.invalid/generate_204
  adb shell settings put global captive_portal_mode 0
}
validation_readback(){
  local path="$1"
  for key in captive_portal_mode captive_portal_https_url captive_portal_http_url captive_portal_fallback_url captive_portal_other_fallback_urls;do
    printf "%s=" "$key";adb shell settings get global "$key" | tr -d '\r'
  done > "$path"
}
require_validation(){
  local path="$1"
  validation_readback "$path"
  grep -Fx 'captive_portal_mode=0' "$path"
  grep -Fx 'captive_portal_https_url=https://qa-validation.invalid/generate_204' "$path"
  for key in captive_portal_http_url captive_portal_fallback_url captive_portal_other_fallback_urls;do
    grep -Fx "$key=http://qa-validation.invalid/generate_204" "$path"
  done
}
configure_validation
adb reboot
timeout 240 adb wait-for-device
for attempt in {1..100};do [[ "$(timeout 10 adb shell getprop sys.boot_completed | tr -d '\r')" = 1 ]] && break;sleep 3;done
test "$(adb shell getprop sys.boot_completed | tr -d '\r')" = 1
adb shell input keyevent 82
adb shell wm dismiss-keyguard || true
for i in 1 2 3;do adb root || true;timeout 60 adb wait-for-device;[[ "$(adb shell id -u | tr -d '\r')" = 0 ]] && break;sleep 1;done
test "$(adb shell id -u | tr -d '\r')" = 0
adb shell svc data disable
adb shell svc wifi disable
# Preserve the failed reboot readback as evidence rather than treating OS
# validation packets as app traffic or weakening the proof-window assertions.
validation_readback "$OUT/validation-setting-after-reboot.txt"
for i in {1..15};do
  timeout 12 adb shell dumpsys connectivity > "$OUT/validation-interfaces-down.txt"
  if ! grep -Eq 'NetworkAgentInfo.*type: WIFI.*state: CONNECTED/CONNECTED' "$OUT/validation-interfaces-down.txt";then break;fi
  sleep 1
done
if grep -Eq 'NetworkAgentInfo.*type: WIFI.*state: CONNECTED/CONNECTED' "$OUT/validation-interfaces-down.txt";then
  echo "PHYSICAL_WIFI_STILL_CONNECTED";exit 1
fi
adb shell settings put global private_dns_mode off
configure_validation
require_validation "$OUT/validation-setting-before-wifi.txt"
adb shell svc wifi enable
sleep 8
adb install -r "$LAB/app-debug.apk"
require_validation "$OUT/validation-setting.txt"
# Both API30 images periodically fail to reconnect Wi-Fi after reboot.
# Observe a real connected AndroidWifi default network, not just svc status,
# before starting the capture window. No validation-domain probe is sent here.
wifi_default_id(){
  local snapshot="$OUT/physical-ready-current.txt" id
  timeout 12 adb shell dumpsys connectivity | tr -d '\r' > "$snapshot" || return 1
  id="$(sed -nE 's/^Active default network: ([0-9]+)$/\1/p' "$snapshot")"
  [[ "$id" =~ ^[0-9]+$ ]] || return 1
  grep -E "NetworkAgentInfo.*type: WIFI.*state: CONNECTED/CONNECTED.*network\{$id\}.*Transports: WIFI.*NOT_VPN" "$snapshot" >/dev/null || return 1
  printf '%s\n' "$id"
}
wait_wifi_stable(){
  local current previous="" stable=0
  for i in {1..25};do
    current="$(wifi_default_id)" || current=""
    if [[ -n "$current" && "$current" == "$previous" ]];then
      stable=$((stable+1))
      if ((stable>=3));then return 0;fi
    else stable=0;fi
    previous="$current";sleep 2
  done
  return 1
}
require_wifi(){
  local label="$1"
  if ! wait_wifi_stable;then
    # Recovery occurs strictly BEFORE the respective negative/positive test.
    # This is an isolated disposable emulator, never a user's device.
    echo "PHYSICAL_WIFI_RECOVERY $label"
    adb shell svc wifi disable;sleep 2;adb shell svc wifi enable;sleep 3
    # API30 Google images may persist a permanently disabled AndroidWifi
    # after isolated validation is intentionally unavailable. A radio toggle
    # alone cannot re-enable this saved open test network. Explicit selection
    # resets that state; still require a stable real default Wi-Fi afterwards.
    timeout 15 adb shell cmd wifi list-networks > "$OUT/wifi-saved-$label.txt" 2>&1 || true
    timeout 15 adb shell cmd wifi connect-network AndroidWifi open > "$OUT/wifi-connect-$label.txt" 2>&1 || true
    if ! wait_wifi_stable;then
      # Re-create ONLY the built-in disposable emulator AP when the explicit
      # connection didn't clear its bad saved selection state.
      local network_id
      network_id="$(awk '$1 ~ /^[0-9]+$/ && $2=="AndroidWifi" {print $1; exit}' "$OUT/wifi-saved-$label.txt")"
      if [[ "$network_id" =~ ^[0-9]+$ ]];then
        timeout 15 adb shell cmd wifi forget-network "$network_id" > "$OUT/wifi-forget-$label.txt" 2>&1 || true
        timeout 15 adb shell cmd wifi connect-network AndroidWifi open >> "$OUT/wifi-connect-$label.txt" 2>&1 || true
      fi
    fi
    wait_wifi_stable || {
      adb shell dumpsys wifi > "$OUT/wifi-unavailable-$label.txt" 2>&1 || true
      cp "$OUT/physical-ready-current.txt" "$OUT/connectivity-unavailable-$label.txt"
      echo "PHYSICAL_WIFI_UNAVAILABLE $label";return 1
    }
  fi
  cp "$OUT/physical-ready-current.txt" "$OUT/connectivity-ready-$label.txt"
  echo "PHYSICAL_WIFI_READY $label"
}
require_wifi negative
require_validation "$OUT/validation-setting-pre-negative.txt"
adb logcat -c
set +e
timeout 240 python3 experiments/xray-android/qa/api30-proof-ui.py "$OUT" | tee "$OUT/negative-result.txt"
NEG=${PIPESTATUS[0]}
set -e
# Positive control exactly same APK with real controlled peer; no external provider.
adb shell am force-stop org.vento.xraylab.safety
adb shell pm clear org.vento.xraylab.safety
adb shell cmd appops set org.vento.xraylab.safety ACTIVATE_VPN allow
python3 experiments/xray-android/fixture.py "$LAB" > "$OUT/server-http.log" 2>&1 &
HTTP_PID=$!
for n in {1..20};do [[ -s "$LAB/server.json" && -s "$LAB/client-params.txt" ]] && break;sleep 1;done
mapfile -t PARAMS < "$LAB/client-params.txt"
chmod +x "$LAB/libxray-linux-x64/xray"
"$LAB/libxray-linux-x64/xray" run -config "$LAB/server.json" -set-dns=false > "$OUT/xray-peer.log" 2>&1 &
XRAY_PID=$!;sleep 2;kill -0 "$XRAY_PID"
curl -fsS http://127.0.0.1:18080/check | grep -Fx VENTO_XRAY_FIXTURE_OK
require_wifi positive
# Independently prove the physical host alias is reachable before testing
# the VPN itself. This local request never substitutes for the TUN witness.
printf 'GET /check HTTP/1.0\r\nHost: fixture.test\r\n\r\n' |
  timeout 10 adb shell 'toybox nc -w 5 10.0.2.2 18080' | grep -F VENTO_XRAY_FIXTURE_OK
timeout 100 adb shell am instrument -w -r -e transportOnly wifi -e realityKey "${PARAMS[0]}" -e certPin "${PARAMS[1]}" -e certDer "$(openssl x509 -in "$LAB/tls-cert.pem" -outform DER | base64 -w0)" org.vento.xraylab.safety/org.vento.xraylab.UserAppInstrumentation | tee "$OUT/positive-result.txt"
grep -Fx 'APP_FAILURES=0' "$OUT/positive-result.txt"
grep -F 'verifiedTLS204=1' "$OUT/positive-result.txt"
grep -F '"GET /auto204 HTTP/1.1" 204' "$OUT/server-http.log"
echo "NEGATIVE_UI_RC=$NEG" | tee "$OUT/summary.txt"
test "$NEG" = 0
grep -Fx 'CLOSED_PROOF_RESULT manual_settled=2 false_verified=0 auto=no-verified' "$OUT/negative-result.txt"
grep -Fx 'BASELINE_PROOF_DNS=0' "$OUT/negative-result.txt"
grep -F "DNS b'lan-vpn.test' 1 answered True transport TCP" "$OUT/server-http.log"
python3 - "$OUT" <<'PY'
import json,pathlib,sys
out=pathlib.Path(sys.argv[1])
windows={r["kind"]:r["host_time_ns"] for r in map(json.loads,(out/"windows.jsonl").read_text().splitlines())}
start,end=windows["baseline-start"],windows["auto-end"]
queries=[r for r in map(json.loads,(out/"physical-dns.jsonl").read_text().splitlines()) if start<=r["host_time_ns"]<=end and r["name"]=="connectivitycheck.gstatic.com"]
print("APP_PROOF_PHYSICAL_DNS="+str(len(queries)))
assert not queries
PY

