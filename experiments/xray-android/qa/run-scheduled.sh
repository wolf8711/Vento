#!/usr/bin/env bash
set -euo pipefail
LAB=/tmp/xray-lab
OUT="$LAB/scheduled"
mkdir -p "$OUT"
test "${GITHUB_ACTIONS:-}" = true
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
python3 experiments/xray-android/fixture.py "$LAB" > "$OUT/http.log" 2>&1 &
HTTP_PID=$!
trap 'kill "$HTTP_PID" 2>/dev/null || true; if [[ -n "${XRAY_PID:-}" ]]; then kill "$XRAY_PID" 2>/dev/null || true; fi' EXIT
for n in {1..20};do [[ -s "$LAB/server.json" ]]&&break;sleep 1;done
test -s "$LAB/server.json"
mapfile -t PARAMS < "$LAB/client-params.txt"
"$LAB/libxray-linux-x64/xray" run -config "$LAB/server.json" -set-dns=false > "$OUT/server.log" 2>&1 &
XRAY_PID=$!
sleep 2
kill -0 "$XRAY_PID"
curl -fsS http://127.0.0.1:18080/check | grep -Fx VENTO_XRAY_FIXTURE_OK
# Positive control on one disposable physical emulator transport before VPN.
adb shell svc wifi enable
adb shell svc data disable
sleep 3
check_peer(){ printf 'GET /check HTTP/1.0\r\nHost: fixture.test\r\n\r\n' | timeout 6 adb shell 'toybox nc -w 3 10.0.2.2 18080' | grep -F VENTO_XRAY_FIXTURE_OK; }
# Require two consecutive actual peer responses before accepting either
# disposable transport. A one-off preflight success is not a stable route.
wait_peer(){
  local stable=0
  for attempt in {1..10};do
    if check_peer;then
      stable=$((stable+1))
      if [[ "$stable" = 2 ]];then return 0;fi
    else stable=0;fi
    sleep 1
  done
  return 1
}
if wait_peer;then
  echo PHYSICAL_PEER_READY_WIFI
else
  adb shell svc data enable
  adb shell svc wifi disable
  if wait_peer;then echo PHYSICAL_PEER_READY_CELLULAR
  else
    adb shell ip addr > "$OUT/pre-test-interfaces.log" || true
    adb shell dumpsys connectivity > "$OUT/pre-test-connectivity.log" || true
    echo PHYSICAL_PEER_UNAVAILABLE;exit 1
  fi
fi
adb shell ip addr > "$OUT/pre-test-interfaces.log"
adb install -r "$LAB/app-debug.apk" | tee "$OUT/apk.log"
# Test fixture only. Android 13+ notification permission is explicitly granted
# on this disposable emulator; the app never grants itself permission.
if [[ "$(adb shell getprop ro.build.version.sdk | tr -d '\r')" -ge 33 ]]; then
  adb shell pm grant org.vento.xraylab.safety android.permission.POST_NOTIFICATIONS
fi
adb shell cmd appops set org.vento.xraylab.safety ACTIVATE_VPN allow
adb logcat -c
set +e
timeout 360 adb shell am instrument -w -r -e scheduleOnly true -e realityKey "${PARAMS[0]}" -e certPin "${PARAMS[1]}" -e certDer "$(openssl x509 -in "$LAB/tls-cert.pem" -outform DER | base64 -w0)" org.vento.xraylab.safety/org.vento.xraylab.UserAppInstrumentation | tee "$OUT/user-app.log"
rc=${PIPESTATUS[0]}
adb logcat -d > "$OUT/android.log"
set -e
test "$rc" = 0
grep -Fx 'APP_FAILURES=0' "$OUT/user-app.log"
test "$(grep -c '^PASS ' "$OUT/user-app.log")" = 4
grep -Fx 'PASS Framework schedule background refresh and interval generation' "$OUT/user-app.log"
grep -Fx 'SCHEDULED_SOURCE_MINIMUM_PASS skipped_slow=1 updated_preserved=1 exact_identity=1' "$OUT/user-app.log"
grep -Fx 'SCHEDULED_SOURCE_OVERRIDE_PASS opt_out=1 reenabled=1 persisted=1 exact_identity=1 skipped=1' "$OUT/user-app.log"
grep -Fx 'SCHEDULED_BACKGROUND_PASS no_route=1 closed_activity=1 exact_row=1 interval_retired=1 cooldown=1 session_stable=1' "$OUT/user-app.log"
grep -Fx 'TUN_TRAFFIC_BACKGROUND_PASS positive=1 same_generation=1 monotonic=1' "$OUT/user-app.log"
grep -Fx 'TUN_TRAFFIC_HISTORY_BACKGROUND_PASS activity_destroyed=1 positive=1 stopped=1 cleared=1' "$OUT/user-app.log"
grep -Fx 'PASS Active source opt-out cancels held schedule and preserves manual refresh' "$OUT/user-app.log"
grep -Fx 'ACTIVE_SOURCE_OPT_OUT_PASS retired=1 no_overwrite=1 skipped=1 manual=1 persisted=1 session_stable=1' "$OUT/user-app.log"
# Exact persisted archive from measured background traffic, not synthetic counters.
seed=$(grep -E '^TUN_TRAFFIC_ARCHIVE_SEED pid=[1-9][0-9]* ms=[1-9][0-9]* up=[1-9][0-9]* down=[1-9][0-9]* sha=[0-9a-f]{64}$' "$OUT/user-app.log")
test "$(printf '%s\n' "$seed" | wc -l)" = 1
expected=$(printf '%s\n' "$seed" | sed -E 's/^TUN_TRAFFIC_ARCHIVE_SEED pid=([0-9]+) ms=([0-9]+) up=([0-9]+) down=([0-9]+) sha=([0-9a-f]{64})$/\1:\2:\3:\4:\5/')
http_before=$(sha256sum "$OUT/http.log" | cut -d' ' -f1)
# Isolated CI emulator only: force-stop removes the actual process, then start
# instrumentation in a new process without resuming recording or modifying network.
for phase in read empty; do
  adb shell am force-stop org.vento.xraylab.safety
  for n in {1..20};do [[ -z "$(adb shell pidof org.vento.xraylab.safety | tr -d '\r')" ]] && break;sleep 1;done
  test -z "$(adb shell pidof org.vento.xraylab.safety | tr -d '\r')"
  printf 'ARCHIVE_PROCESS_STOPPED phase=%s\n' "$phase" | tee -a "$OUT/archive-cold.log"
  timeout 90 adb shell am instrument -w -r -e archivePhase "$phase" -e archiveExpected "$expected" org.vento.xraylab.safety/org.vento.xraylab.UserAppInstrumentation | tee "$OUT/archive-$phase.log"
  grep -Fx 'APP_FAILURES=0' "$OUT/archive-$phase.log"
  test "$(grep -c '^PASS ' "$OUT/archive-$phase.log")" = 1
  if [[ "$phase" = read ]]; then
    marker=$(grep -E '^TUN_TRAFFIC_ARCHIVE_COLD_READ pid=[1-9][0-9]* exact=1 ciphertext_unchanged=1 no_resume=1 deleted=1 no_key=1$' "$OUT/archive-$phase.log")
    pid=$(printf '%s\n' "$marker"|sed -E 's/^TUN_TRAFFIC_ARCHIVE_COLD_READ pid=([0-9]+) .*/\1/')
    test "$pid" != "${expected%%:*}"
    expected="$pid:${expected#*:}"
  else
    grep -E '^TUN_TRAFFIC_ARCHIVE_COLD_EMPTY pid=[1-9][0-9]* deleted=1 no_key=1 no_resume=1$' "$OUT/archive-$phase.log"
  fi
done
test "$http_before" = "$(sha256sum "$OUT/http.log" | cut -d' ' -f1)"
printf 'ARCHIVE_COLD_HOST_PASS distinct_processes=1 no_http=1\n' | tee -a "$OUT/archive-cold.log"
grep -Fx 'PASS Local expiry reminder through framework without VPN' "$OUT/user-app.log"
grep -Fx 'EXPIRY_LOCAL_JOB_PASS default_off=1 background=1 counts=1 dedupe=1 lead=1 cancelled=1 private=1 no_vpn=1' "$OUT/user-app.log"
for mode in background interval-hold optout-hold optout-manual; do
  test "$(grep -c "^SCHEDULED_SUBSCRIPTION route=VPN mode=$mode$" "$OUT/http.log")" = 1
done
if grep -F 'SCHEDULED_SUBSCRIPTION route=DIRECT' "$OUT/http.log";then exit 1;fi
test "$(grep -c '^SCHEDULED_SUBSCRIPTION route=VPN' "$OUT/http.log")" = 4
printf 'SCHEDULED_HOST_ROUTE_PASS exact=4 direct=0\n' | tee "$OUT/host-proof.log"
grep -Fx 'PASS Scheduled selector exact member and changed endpoint isolation' "$OUT/user-app.log"
grep -Fx 'CLASH_SELECTOR_SCHEDULED_PASS exact=1 changed_pending=1 isolated_sources=1 closed_activity=1 session_stable=1 real_tun=1' "$OUT/user-app.log"
for mode in same changed; do
  test "$(grep -c "^CLASH_SCHEDULED_SUBSCRIPTION route=VPN mode=$mode$" "$OUT/http.log")" = 1
done
if grep -F 'CLASH_SCHEDULED_SUBSCRIPTION route=DIRECT' "$OUT/http.log";then exit 1;fi
test "$(grep -c '^CLASH_SCHEDULED_SUBSCRIPTION route=VPN' "$OUT/http.log")" = 2
test "$(grep -Fc '[clash-select-b -> http-fixture]' "$OUT/server.log")" = 1
test "$(grep -Fc 'GET /clash-scheduled-b HTTP/1.0' "$OUT/http.log")" = 1
printf 'CLASH_SELECTOR_SCHEDULED_HOST_PASS exact=2 direct=0 route_b=1\n' | tee -a "$OUT/host-proof.log"

adb shell dumpsys jobscheduler > "$OUT/jobs-final.log"
