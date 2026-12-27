#!/usr/bin/env bash
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
LAB=/tmp/xray-lab
mkdir -p "$LAB/transport"
sha256sum "$LAB/app-debug.apk" > "$LAB/transport/apk.log"
python3 experiments/xray-android/fixture.py "$LAB" > "$LAB/http.log" 2>&1 &
HTTP_PID=$!
trap 'cp "$LAB/http.log" "$LAB/server.log" "$LAB/transport/" 2>/dev/null || true; kill "$HTTP_PID" 2>/dev/null || true; if [[ -n "${XRAY_PID:-}" ]]; then kill "$XRAY_PID" 2>/dev/null || true; fi' EXIT
for n in {1..20}; do [[ -s "$LAB/server.json" && -s "$LAB/client-params.txt" ]] && break; sleep 1; done
mapfile -t PARAMS < "$LAB/client-params.txt"
"$LAB/libxray-linux-x64/xray" run -config "$LAB/server.json" -set-dns=false > "$LAB/server.log" 2>&1 &
XRAY_PID=$!
sleep 2
kill -0 "$XRAY_PID"
curl -fsS http://127.0.0.1:18080/check | grep -Fx VENTO_XRAY_FIXTURE_OK
adb install -r "$LAB/app-debug.apk"
check_peer(){ printf 'GET /check HTTP/1.0\r\nHost: fixture.test\r\n\r\n' | timeout 6 adb shell 'toybox nc -w 3 10.0.2.2 18080' | grep -F VENTO_XRAY_FIXTURE_OK; }
for transport in wifi cellular; do
  adb shell am force-stop org.vento.xraylab.safety
  adb shell pm clear org.vento.xraylab.safety | grep -Fx Success
  adb shell cmd appops set org.vento.xraylab.safety ACTIVATE_VPN allow
  if [[ "$transport" == cellular ]]; then
    adb shell svc data enable
    adb shell svc wifi disable
  else
    adb shell svc wifi enable
    adb shell svc data disable
  fi
  # A first successful peer probe can still use the old Wi-Fi default while
  # telephony is switching. Require the requested actual default network and two
  # consecutive positive controls on the identical network ID.
  active_transport_id(){
    adb shell dumpsys connectivity | python3 -c '
import re,sys
text=sys.stdin.read()
m=re.search(r"(?m)^\s*Active default network:\s*(\d+)",text)
if not m: sys.exit(1)
n=m.group(1)
line=next((x for x in text.splitlines() if "NetworkAgentInfo{" in x and "network{"+n+"}" in x),"")
wifi="Transports: WIFI" in line or "type: WIFI" in line or "ni{WIFI CONNECTED" in line
cell="Transports: CELLULAR" in line or "type: MOBILE" in line or "ni{MOBILE CONNECTED" in line
if sys.argv[1]=="wifi" and wifi and not cell or sys.argv[1]=="cellular" and cell and not wifi: print(n)
else: sys.exit(1)
' "$transport"
  }
  ready=0
  for attempt in {1..30}; do
    first=$(active_transport_id || true)
    if [[ -n "$first" ]] && check_peer;then
      sleep 1
      second=$(active_transport_id || true)
      if [[ "$first" == "$second" ]] && check_peer;then ready=1;break;fi
    fi
    sleep 1
  done
  adb shell dumpsys connectivity > "$LAB/transport/$transport-before.log"
  if [[ "$ready" != 1 ]];then echo "PHYSICAL_PEER_UNAVAILABLE transport=$transport";exit 1;fi
  printf 'PHYSICAL_TRANSPORT_READY %s network=%s\n' "$transport" "$first" | tee -a "$LAB/transport/results.log"
  # Count receiver-side requests, not app labels. The RFC2544 target is routed
  # only by the controlled Xray peer to its private loopback TLS listener.
  before_get=$(grep -c '"GET /auto204 HTTP/.*" 204' "$LAB/http.log" || true)
  before_peer=$(grep -cF 'accepted tcp:198.18.0.1:18456 [https-fixture]' "$LAB/server.log" || true)
  adb logcat -c
  set +e
  timeout 120 adb shell am instrument -w -r -e transportOnly "$transport" -e realityKey "${PARAMS[0]}" -e certPin "${PARAMS[1]}" -e certDer "$(openssl x509 -in "$LAB/tls-cert.pem" -outform DER | base64 -w0)" org.vento.xraylab.safety/org.vento.xraylab.UserAppInstrumentation | tee "$LAB/transport/auto-$transport.log"
  rc=${PIPESTATUS[0]}
  adb logcat -d > "$LAB/transport/auto-$transport-android.log"
  adb shell dumpsys connectivity > "$LAB/transport/$transport-after.log"
  set -e
  test "$rc" = 0
  grep -Fx 'APP_FAILURES=0' "$LAB/transport/auto-$transport.log"
  grep -Fx "PASS Actual $transport AUTO category and HTTPS through TUN" "$LAB/transport/auto-$transport.log"
  if [[ "$transport" == wifi ]]; then selected=0;else selected=1;fi
  grep -Fx "TRANSPORT_UI_READY transport=$transport eligible=1 selected=$selected verifiedTLS204=1" "$LAB/transport/auto-$transport.log"
  adb exec-out run-as org.vento.xraylab.safety cat "files/auto-$transport-ui.png" > "$LAB/transport/auto-$transport-ui.png"
  after_get=$(grep -c '"GET /auto204 HTTP/.*" 204' "$LAB/http.log" || true)
  after_peer=$(grep -cF 'accepted tcp:198.18.0.1:18456 [https-fixture]' "$LAB/server.log" || true)
  test "$((after_get-before_get))" -ge 1
  test "$((after_peer-before_peer))" -ge 1
  printf 'TRANSPORT_PEER_PASS %s tls204=%s peer_accept=%s\n' "$transport" "$((after_get-before_get))" "$((after_peer-before_peer))" | tee -a "$LAB/transport/results.log"
done
cp "$LAB/http.log" "$LAB/server.log" "$LAB/transport/"
adb shell svc wifi enable
adb shell svc data disable
