#!/usr/bin/env bash
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
LAB=/tmp/xray-lab
mkdir -p "$LAB/lan"
sha256sum "$LAB/app-debug.apk" "$LAB/probe.apk" > "$LAB/lan/apk.log"
python3 experiments/xray-android/fixture.py "$LAB" > "$LAB/http.log" 2>&1 &
HTTP_PID=$!
cleanup(){
  if [[ -n "${OBS_PID:-}" ]];then kill "$OBS_PID" 2>/dev/null || true;fi
  if [[ -s "$LAB/lan/host-observer.pid" ]];then
    capture_pid=$(cat "$LAB/lan/host-observer.pid")
    if [[ "$capture_pid" =~ ^[0-9]+$ ]];then sudo -n kill -INT "$capture_pid" 2>/dev/null || true;fi
  fi
  if [[ -n "${CAP_PID:-}" ]];then wait "$CAP_PID" 2>/dev/null || true;fi
  rm -f "$LAB/lan/host-observer.pid"
  if [[ "${PEER_USER:-0}" != 0 ]];then
    adb shell am stop-user -w -f "$PEER_USER" >/dev/null 2>&1 || true
    adb shell pm remove-user "$PEER_USER" >/dev/null 2>&1 || true
  fi
  cp "$LAB/http.log" "$LAB/server.log" "$LAB/lan/" 2>/dev/null || true
  adb shell iptables -L VENTO_LAN_QA -n -v -x > "$LAB/lan/direct-counter.log" 2>/dev/null || true
  adb shell iptables -D OUTPUT -j VENTO_LAN_QA >/dev/null 2>&1 || true
  adb shell iptables -F VENTO_LAN_QA >/dev/null 2>&1 || true
  adb shell iptables -X VENTO_LAN_QA >/dev/null 2>&1 || true
  kill "$HTTP_PID" 2>/dev/null || true
  if [[ -n "${XRAY_PID:-}" ]];then kill "$XRAY_PID" 2>/dev/null || true;fi
}
trap cleanup EXIT
for n in {1..20};do [[ -s "$LAB/server.json" && -s "$LAB/client-params.txt" ]] && break;sleep 1;done
mapfile -t PARAMS < "$LAB/client-params.txt"
"$LAB/libxray-linux-x64/xray" run -config "$LAB/server.json" -set-dns=false > "$LAB/server.log" 2>&1 &
XRAY_PID=$!
sleep 2
kill -0 "$XRAY_PID"
curl -fsS http://127.0.0.1:18080/check | grep -Fx VENTO_XRAY_FIXTURE_OK
adb install -r "$LAB/app-debug.apk"
adb install -r "$LAB/probe.apk"
for attempt in 1 2 3;do
  adb root || true
  timeout 60 adb wait-for-device
  if [[ "$(adb shell id -u | tr -d '\r')" = 0 ]];then break;fi
  sleep 2
done
test "$(adb shell id -u | tr -d '\r')" = 0
# Public-address target is redirected exclusively by the controlled peer.
# Guard against accidental external contact on a broken implementation and
# independently count any direct physical attempt; test requires zero hits.
adb shell iptables -N VENTO_LAN_QA
adb shell iptables -A VENTO_LAN_QA -d 93.184.216.34/32 -p tcp --dport 18456 '!' -o tun+ -j REJECT
adb shell iptables -I OUTPUT 1 -j VENTO_LAN_QA
adb shell svc wifi enable
# On cold API33 the Wi-Fi address may be absent after adb root/reconnect.
# Wait for Wi-Fi itself, then disable cellular; never accept an idle/missing
# Wi-Fi interface or run the product test via mobile fallback.
PEER_USER=0
# Protected ingress listener: repeat same-user independent ordinary UID
# to the exact selected private WiFi address on each API; no secondary user.
echo "LAN_PEER_USER=$PEER_USER" | tee "$LAB/lan/peer-user.log"
adb shell cmd appops set org.vento.xraylab.safety ACTIVATE_VPN allow
check_peer(){ printf 'GET /check HTTP/1.0\r\nHost: fixture.test\r\n\r\n' | timeout 6 adb shell 'toybox nc -w 3 10.0.2.2 18080' | grep -F VENTO_XRAY_FIXTURE_OK; }
wifi_ready=0
for attempt in {1..60};do
  if adb shell ip -4 addr show wlan0 | grep -Eq 'inet 10\.0\.2\.[0-9]+/';then
    wifi_ready=1;break
  fi
  sleep 1
done
adb shell ip -4 addr show > "$LAB/lan/wifi-before.log" || true
adb shell cmd wifi status >> "$LAB/lan/wifi-before.log" 2>&1 || true
test "$wifi_ready" = 1
adb shell svc data disable
ready=0
for attempt in {1..60};do
  if adb shell ip -4 addr show wlan0 | grep -Eq 'inet 10\.0\.2\.[0-9]+/' && check_peer;then
    sleep 1
    if adb shell ip -4 addr show wlan0 | grep -Eq 'inet 10\.0\.2\.[0-9]+/' && check_peer;then ready=1;break;fi
  fi
  sleep 1
done
adb shell dumpsys connectivity > "$LAB/lan/before.log"
adb shell ip -4 addr show >> "$LAB/lan/wifi-before.log" || true
test "$ready" = 1
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard
adb logcat -c
# This CI host contains only controlled fixture endpoints. Observe TCP header
# summaries on loopback, not payload, to distinguish a missing upstream
# connection from TLS/HTTP failure. No physical device or provider is queried.
if command -v tcpdump >/dev/null && sudo -n true;then
  sudo -n timeout 250 sh -c 'echo $$ > "$1"; exec tcpdump -i lo -nn -tt -l -q -c 300 "tcp and (port 18443 or port 18456)"' sh "$LAB/lan/host-observer.pid" > "$LAB/lan/host-probe-metadata.log" 2>&1 &
  CAP_PID=$!
else
  echo "HOST_OBSERVER_UNAVAILABLE" > "$LAB/lan/host-probe-metadata.log"
fi
# Root only in disposable CI. Record actual local listeners/connections, not
# packets/credential payloads, to locate a same-device route or accept failure.
(while true;do date -u '+%H:%M:%S.%N';adb shell ss -ltn | grep -E '10\.0\.2\.' || true;adb shell ss -tn | grep -E '10\.0\.2\.|10\.78\.0\.2|198\.18\.0\.1:18456' || true;sleep 0.4;done) > "$LAB/lan/local-sockets.log" 2>&1 &
OBS_PID=$!
set +e
timeout 240 adb shell am instrument -w -r -e lanOnly true -e lanPeerUser "$PEER_USER" -e realityKey "${PARAMS[0]}" -e certPin "${PARAMS[1]}" -e certDer "$(openssl x509 -in "$LAB/tls-cert.pem" -outform DER | base64 -w0)" org.vento.xraylab.safety/org.vento.xraylab.UserAppInstrumentation | tee "$LAB/lan/results.log"
rc=${PIPESTATUS[0]}
adb logcat -d -s AndroidRuntime:E VentoLanQA:I > "$LAB/lan/android.log" || true
set -e
test "$rc" = 0
grep -Fx 'APP_FAILURES=0' "$LAB/lan/results.log"
grep -Fx 'LAN_QA_NEGATIVE_PASS noauth wrongpass udp private_ip private_dns http_auth malformed' "$LAB/lan/results.log"
grep -Fx 'LAN_QA_TLS_PASS socks5=1 http_connect=1 independent_uid=1' "$LAB/lan/results.log"
grep -Fx 'LAN_QA_STOP_PASS held_closed new_rejected no_credential_log' "$LAB/lan/results.log"
grep -Fx 'LAN_QA_CORE_LOSS_PASS held_closed java_tun_held no_restart' "$LAB/lan/results.log"
grep -Fx 'LAN_QA_LOSS_PASS held_closed no_restart rotated_password' "$LAB/lan/results.log"
grep -F "DNS b'lan-vpn.test' 1 answered True transport TCP" "$LAB/http.log"
grep -F "DNS b'lan-private.test' 1 answered True transport TCP" "$LAB/http.log"
test "$(grep -c '"GET /lan-share-ok HTTP/.*" 204' "$LAB/http.log")" = 2
test "$(grep -c '"GET /lan-hold HTTP/.*" 200' "$LAB/http.log")" = 3
test "$(grep -cF 'accepted tcp:93.184.216.34:18456 [https-fixture]' "$LAB/server.log")" = 5
adb shell iptables -L VENTO_LAN_QA -n -v -x > "$LAB/lan/direct-counter.log"
test "$(awk '/REJECT/ {print $1}' "$LAB/lan/direct-counter.log")" = 0
echo 'LAN_PEER_PASS tls204=2 authenticated_peer_connections=5 direct_attempts=0' | tee -a "$LAB/lan/results.log"
