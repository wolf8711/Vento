#!/usr/bin/env bash
set -euo pipefail
LAB=/tmp/xray-lab
python3 experiments/xray-android/fixture.py "$LAB" > "$LAB/http.log" 2>&1 &
HTTP_PID=$!
trap 'kill "$HTTP_PID" 2>/dev/null || true; if [[ -n "${XRAY_PID:-}" ]]; then kill "$XRAY_PID" 2>/dev/null || true; fi' EXIT
for n in {1..20}; do [[ -s "$LAB/server.json" ]] && break; sleep 1; done
"$LAB/libxray-linux-x64/xray" run -config "$LAB/server.json" -set-dns=false > "$LAB/server.log" 2>&1 &
XRAY_PID=$!
sleep 2
kill -0 "$XRAY_PID"
curl -fsS http://127.0.0.1:18080/check | grep -Fx VENTO_XRAY_FIXTURE_OK
adb install -r experiments/xray-android/app/build/outputs/apk/debug/app-debug.apk
adb shell cmd appops set org.vento.xraylab ACTIVATE_VPN allow
adb logcat -c
set +e
timeout 120 adb shell am instrument -w -r org.vento.xraylab/.LabInstrumentation | tee "$LAB/instrumentation.log"
rc=${PIPESTATUS[0]}
adb logcat -d > "$LAB/android.log"
set -e
test "$rc" = 0
grep -F 'FAILURES=0' "$LAB/instrumentation.log"
grep -F 'PASS Actual VPN TUN + VLESS/TCP + HTTP fixture' "$LAB/instrumentation.log"
grep -F 'PASS VLESS XHTTP SOCKS traffic and stop' "$LAB/instrumentation.log"
